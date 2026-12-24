// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Method 2 — context mixing with SSE, the maximum-ratio lane.
//!
//! A bitwise predictor mixes several byte-context models plus a match model,
//! combines them with a logistic mixer, refines the result through two APM/SSE
//! stages, and hands the probability to the binary range coder. This is the
//! PAQ/lpaq family:
//!
//!  * M. Mahoney, "PAQ" series, 2002-2007, <https://mattmahoney.net/dc/paq.html>;
//!  * M. Mahoney, "lpaq1", 2007 (<https://mattmahoney.net/dc/#lpaq>) — the
//!    architecture followed here: order-N hashed contexts, a match model,
//!    logistic mixing, APM/SSE;
//!  * C. Mattern, "Mixing Strategies in Data Compression", DCC 2013, for the
//!    logistic mixing formulation.
//!
//! Deliberate differences from lpaq1 (each measured in `the measurement log`):
//!  * 16-bit probability counters with a fixed adaptation shift instead of
//!    nibble-indexed bit-history states: at 1 MiB blocks the state table would
//!    cost more decoder memory than it returns;
//!  * `stretch`/`squash` are integer tables built from an integer logarithm, so
//!    the encoded bytes are identical on every platform (no libm on any path);
//!  * two APM stages (previous byte, partial byte).
//!
//! No `unsafe`, no allocation during decode beyond the model tables, and every loop
//! is bounded by `expected_len`. The coder is integer-only: `stretch` and `squash` are
//! tables built from an integer logarithm, so no libm is linked and no coded byte
//! depends on the platform. The one float in the file is the ratio in
//! [`detect_record`] - encoder-side only, and confined to operations IEEE-754 rounds
//! exactly, so it cannot turn the record length it picks, or the bytes that length
//! steers, into a property of the host.

use crate::error::{Error, Result};
use crate::rc::{RangeDecoder, RangeEncoder};

pub const METHOD_CM: u8 = 2;
/// CM with an explicit pre-filter: `[4][filter_id][uvar mem][stream]`.
pub const METHOD_CM_FILTERED: u8 = 4;
/// CM primed with an external dictionary (Milestone D):
/// `[7][uvar dict_id][uvar dict_len][uvar mem][stream]`.
///
/// Unlike the LZ lane this cannot turn dictionary material into a single match;
/// instead the models, the word state and the match model are fed the dictionary
/// bytes before coding starts, so the first block byte is predicted from
/// dictionary context. That costs nothing in the payload and is exactly
/// reproducible: the decoder feeds the same bytes through the same integer
/// updates without touching the range decoder.
pub const METHOD_CM_DICT: u8 = 7;
/// Context mixing with the counters tuned for text-like data:
/// `[8][uvar mem][stream]`, same body as method 2 but `rate = 3`, `mixer_lr = 12`
/// instead of `4`/`14`.
///
/// The counter rate and the mixer learning rate are part of the *decoder's*
/// behaviour (it must adapt identically), so a parameter change needs its own
/// method byte: methods 2/4/7 keep the old constants forever, so every payload
/// written by an earlier build still decodes.
///
/// Measured at 1 MiB blocks (CM lane alone): `xml` -3.31%, `samba` -2.65%,
/// `nci8m` -2.42%, `wiki4m` -2.07%, `dickens` -0.47%, but `x-ray` **+0.89%** and
/// `osdb` **+0.26%** - which is why the chooser selects this method only for
/// text-like content (see `cm_tuned_pays`).
pub const METHOD_CM_TUNED: u8 = 8;
/// Model V2 (sparse context + third SSE) with the default counters:
/// `[9][uvar mem][stream]`.
pub const METHOD_CM_V2: u8 = 9;
/// Model V2 with a pre-filter: `[10][filter_id][uvar mem][stream]`.
///
/// Model V2 is measured as strictly better than V1 on every corpus tried
/// (`osdb` -1.33%, `samba` -0.84%, `wiki4m` -0.50%, `dickens` -0.43% at 1 MiB
/// blocks), so the encoder always emits 9/10 (or the tuned-tuning pair below);
/// methods 2/4/7/8 stay frozen on V1 so archives written by older builds decode
/// byte-identically.
pub const METHOD_CM_V2_FILTERED: u8 = 10;
/// Model V2 with the text-tuned counters: `[11][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V2: u8 = 11;
/// Model V2 with a slower mixer (`rate = 4`, `mixer_lr = 10`):
/// `[12][uvar mem][stream]`.
///
/// The mixer learning rate is decoder behaviour exactly like the counter rate, so
/// a different one needs its own method byte (methods 2/4/7/8/9/10/11 keep theirs
/// forever). Measured on the CM lane at 1 MiB blocks against the default
/// `mixer_lr = 14` of methods 9/10: `osdb` **-2.97%** (2,843,206 vs 2,930,258),
/// `x-ray` **-1.26%** (4,092,460 vs 4,144,827). Text goes the other way, which is
/// why the chooser runs both on non-text blocks and keeps the smaller payload
/// instead of deciding by content class.
pub const METHOD_CM_SLOW_V2: u8 = 12;
/// Model V3 (V2 plus order 5) with the default counters: `[14][uvar mem][stream]`.
///
/// Unlike methods 9/10, which take the adaptation rates from the caller, 14/15
/// carry the *whole* parameter set in the method byte (rates 4/14, the default
/// pair), so the payload is self-describing: any decoder reads it correctly no
/// matter which `CmParams` the caller passed. Older method bytes keep their old
/// behaviour because they are frozen.
pub const METHOD_CM_V3: u8 = 14;
/// Model V3 with a pre-filter: `[15][filter_id][uvar mem][stream]`.
pub const METHOD_CM_V3_FILTERED: u8 = 15;
/// Model V3 with the text-tuned counters: `[16][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V3: u8 = 16;
/// Model V3 with the wide counters: `[17][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V3: u8 = 17;
/// Model V4 with the text-tuned rates **and** the blended SSE tail:
/// `[22][uvar mem][stream]`.
///
/// The far end of the model averages four probability sources - the mixer output
/// and three SSE stages - and until now it averaged them equally. Sweeping the
/// weights found that the `prev_byte`-keyed stage should carry most of the weight:
///
/// | weights (mixer, prev, c0, match) | `wiki4m` | `x-ray` | `dickens` |
/// |---|---|---|---|
/// | 1,1,1,1 (equal, methods 18-21) | 1,138,467 | 3,902,512 | 2,767,962 |
/// | 1,2,1,2 | 1,136,204 | 3,900,772 | - |
/// | 1,3,1,2 | 1,134,942 | 3,898,996 | - |
/// | **1,5,1,2** | **1,134,384** | **3,898,459** | **2,754,254** |
/// | 1,5,1,3 | 1,134,202 | 3,898,677 | 2,754,564 |
/// | 1,8,1,2 | 1,134,981 | 3,899,647 | - |
///
/// `1,5,1,2` wins on two of the three and is within 0.02% on the third, so it is
/// the shipped blend for the text path (this method) and for the binary path
/// ([`METHOD_CM_WIDE_V2_BLEND`]). Methods 18-21 keep the equal average: they were
/// emitted by an earlier build of this branch and stay decodable.
pub const METHOD_CM_TUNED_V4_BLEND: u8 = 22;
/// Model V4 with count-based adaptive counters, `mixer_lr = 12` and the blended
/// SSE tail: `[24][uvar mem][stream]` - the text path of this codec.
///
/// Counters carry a 12-bit probability and a 4-bit count and move `1/(count+2)`
/// toward the target, so a fresh counter learns in two steps where the fixed
/// `1/16` rate needed sixteen. Since every block resets the models, that matters
/// every 1 MiB, and it is worth far more than any constant swept so far:
///
/// | corpus | fixed rate (methods 22/23) | adaptive (24/25) | delta |
/// |---|---|---|---|
/// | `xml` (CM lane) | 499,167 | **427,119** | **-14.4%** |
/// | `dickens` | 2,754,254 | **2,490,284** | **-9.6%** |
/// | `wiki4m` | 1,134,384 | **1,047,729** | **-7.6%** |
/// | `osdb` | 2,801,xxx | **2,634,412** | -6.0% |
/// | `x-ray` | 3,898,459 | **3,809,464** | -2.3% |
///
/// With the count driving the rate, `rate` is unused, and re-sweeping the one
/// remaining knob (`mixer_lr`) picks 12 for both content classes, so the text and
/// binary paths differ only in their model generation.
pub const METHOD_CM_TUNED_V4_ADAPT: u8 = 24;
/// Model V2 with adaptive counters, `mixer_lr = 12` and the blended SSE tail:
/// `[25][uvar mem][stream]` - the binary candidate of this codec (measured better
/// than V4 there: `x-ray` 3,809,464 vs 3,813,523, `osdb` 2,634,412 vs 2,639,711).
pub const METHOD_CM_WIDE_V2_ADAPT: u8 = 25;
/// Model V5 (V4 plus stride and skip contexts) with adaptive counters,
/// `mixer_lr = 12` and the blended SSE tail: `[28][uvar mem][stream]`.
///
/// The text path after the canterbury analysis
/// (the notes §6): the corpus loses 91 % of its gap to
/// zpaq on two record-structured binaries, which is a context-set problem.
pub const METHOD_CM_TUNED_V5_ADAPT: u8 = 28;
/// Model V6 (V5 plus the four wider sparse pairs) for the binary path:
/// `[29][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V5_ADAPT: u8 = 29;
/// Model V7 (V6 plus orders 8, 12 and 16): `[30][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V7_ADAPT: u8 = 30;
/// Model V10, the record-length model: `[33][uvar mem][uvar record][stream]`.
///
/// The record length travels in the payload because the decoder has no bytes to
/// detect it from. A zero length means the encoder found no record structure and
/// the model then behaves like V7.
pub const METHOD_CM_RECORD_V10: u8 = 33;
/// Model V5 with the sharpened first SSE stage: `[34][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V5_APM: u8 = 34;
/// Model V10 with the sharpened first SSE stage: `[35][uvar mem][uvar record][stream]`.
pub const METHOD_CM_RECORD_V10_APM: u8 = 35;
/// Model V6 with the sharpened first SSE stage: `[36][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V6_APM: u8 = 36;
/// Method 36's lane with the **APM/SSE adaptation shift at 7** instead of 6, the one
/// adaptation constant a sweep of eleven corpora turned out to disagree about:
/// `[102][uvar mem][stream]`.
///
/// `CmParams::apm_rate` has been frozen at 6 since the sweep that set it - "text best at
/// 6, `x-ray` 0.03 % better at 7, everything else worse" - and no id has carried a second
/// value, because it is decoder behaviour and therefore needs a byte rather than a switch
/// bit. This round priced the four adaptation constants a per-block choice could carry
/// (`the measurement log` §152): of them, only the APM rate has a *stable* per-corpus winner,
/// and on the corpus where method 36 codes the block it is 7:
///
/// * `media`, whole 10,678,530 B block behind filter 11, lane 36, 2^27: **9,929,616 ->
///   9,921,659 B of body, -7,957 (-0.080 %)**, and the same direction on the raw block
///   (-8,305) and on the line-column lane (-8,689) - three instruments, one sign. At the
///   container, `-p ultra -b 16M`, the archive is **9,929,842 -> 9,921,885 B**.
/// * `silesia` and `enwik8` want 7 as well, but their blocks are coded by method 100 and
///   not by this lane, so this id cannot serve them.
///
/// On every other corpus the constant is either worse or noise, and it costs a block
/// nothing to decline it: `encode_wide_best` codes the block under both constants and keeps
/// the smaller, so this id is a candidate the ladder compares by length like any other.
/// Nothing in any payload written before it existed changes meaning: the id was free (101
/// was the highest in use) and no switch word, filter id or minor moves.
pub const METHOD_CM_WIDE_V6_APM7: u8 = 102;
/// Model V7 with the sharpened first SSE stage: `[37][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V7_APM: u8 = 37;
/// Model V11 (V5 with the six-bucket match SSE): `[38][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V11_APM: u8 = 38;
/// Model V14 (V10 with the fast-start mixer): `[43][uvar mem][uvar record][stream]`.
pub const METHOD_CM_RECORD_V14_APM: u8 = 43;
/// Model V16 (V10 with the three-phase warm-up): `[45][uvar mem][uvar record][stream]`.
pub const METHOD_CM_RECORD_V16_APM: u8 = 45;
/// Model V17 (V11 on count-pair counters): `[46][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V17_STATE: u8 = 46;
/// Model V20 (V17's contexts on merged pair slots): `[49][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V20_PAIR: u8 = 49;

/// V11's contexts, state counters, pair mode and the 256x256 block table: the
/// probe lane's best feature word (`16 | 64 | 256`) promoted to a real method byte.
///
/// Measured against `METHOD_CM_TUNED_V20_PAIR` on the corpora: 944,412 B against
/// 945,311 B on a 4 MiB enwik8 slice (-0.095 %) and 7,121,629 B against 7,128,471 B
/// on a full 32 MiB block (-0.096 %), with json, source trees, Silesia and
/// executables unchanged because the pair model wins there. It exists as a first
/// class method because the probe method refuses a declared table above 2^26 and
/// `ultra` works at 2^27: the same configuration inside `METHOD_CM_EXPERIMENT` is
/// unreadable through the container.
pub const METHOD_CM_TUNED_V24_STATE_PAIR: u8 = 55;
/// V20-pair with the match tables at 2^24 instead of 2^20 (the measurement log §2.44).
pub const METHOD_CM_TUNED_V20_PAIR_BM: u8 = 57;
/// V24 state-pair with the match tables at 2^24 instead of 2^20.
pub const METHOD_CM_TUNED_V24_PAIR_BM: u8 = 58;

/// The switch that sharpens the *mixer selector*: the match-length bucket that picks a
/// weight vector is joined by the high nibble of the previous byte, so 2048 vectors
/// become 32768 (the measurement log §2.61). Measured on 4 MiB slices against the same model
/// without it: json -1.25 %, a source tree -1.16 %, enwik8 -0.85 %, csv -0.81 %.
pub const SELECTOR_EXP: u16 = 32;

// ------------------------------------------------------- the match-model switches
//
// These live in the third switch word (`exp3`, bits 7..=15, the rate experiments having
// claimed 0..=6) because `exp` and `exp2` are both full and because that is the word a
// probe can carry. A shipped payload carries them in its method byte instead: the
// continuing match model decodes to different bytes, so it is part of what the payload
// *means* and cannot be a knob (the format definition §5.1.3).

/// The match model keeps its pointer and advances it, instead of re-deriving a match
/// from the hash at every byte boundary. See [`CmModel::new_byte`].
pub const MM_CONTINUE: u16 = 0x0080;
/// Bits 8..=9: minimum verified length before a fresh hash hit is trusted, as
/// `[6, 8, 12, 16][(exp3 >> 8) & 3]`. Six is the shipped rule, i.e. "the hashed context
/// agreed and nothing more".
pub const MM_VERIFY_SHIFT: u32 = 8;
pub const MM_VERIFY_MASK: u16 = 0x0300;
/// The second candidate (`match2`, the 12-byte hash) continues too, so the two pointers
/// both track long repeats instead of one tracking and one sniffing.
pub const MM_CONTINUE2: u16 = 0x0400;
/// Probe only: build the line lane on the merged pair slots (`Model::V29`) rather than
/// the plain line model, so the ladder's own winner can be swept.
pub const MM_PROBE_V29: u16 = 0x0800;
/// Probe only: the 2^24 match tables, i.e. `CmParams::big_match`, carried in the switch
/// word instead of in an environment variable.
///
/// [`MM_BUCKET`] is only reachable *through* the match tables - a bucket of four shares
/// the same total table as four separate slots - so every sweep of the bucket has to say
/// which table size it meant. Before this bit that meant `CM_PROBE_BIG_MATCH`, which is a
/// process-global: the payload did not carry it, so the figure could not be attributed to
/// the configuration that produced it and two arms could not run in one process. With the
/// bit set the probe payload is self-describing again, which is the property the whole
/// probe channel exists for.
pub const MM_PROBE_BIG: u16 = 0x4000;
/// The 6-byte match table is read as a set of [`MATCH_BUCKET`]-way buckets instead of one
/// slot per hash: every still-live candidate in the bucket is verified and the *longest*
/// one is followed, rather than whichever was inserted last.
///
/// The shipped policy is "the most recent occurrence of the last six bytes", which on
/// repeat-heavy data is a near neighbour that is right for six bytes and wrong on the
/// seventh, while the repeat that is still running sits in the same slot, unseen.
/// [`MM_CONTINUE`] recovers a match *once it is running*; this recovers the running one
/// *at the point it starts*, which is the other half of the same defect.
///
/// The total table is the same size either way - a bucket of `k` shares one hash field
/// fewer instead of more slots - so no payload declaring this switch allocates more.
pub const MM_BUCKET: u16 = 0x1000;
/// The same, with two candidates per bucket instead of four: one hash bit less instead
/// of two, which is the cheaper side of the same trade and is what the two depths are
/// for. Exactly one of the two bits may be set.
pub const MM_BUCKET2: u16 = 0x2000;
/// How many candidates one bucket holds when neither bit is set. Only a default: the
/// depth is a field of the model (`CmModel::match_bucket`) because two depths are swept.
pub const MATCH_BUCKET: usize = 4;

/// Verified length a fresh match needs for each [`MM_VERIFY_SHIFT`] setting.
pub const MM_VERIFY: [usize; 4] = [6, 8, 12, 16];

// -------------------------------------------------- the long-context switches
//
// These live in the fourth switch word (`exp4`), because `exp` and `exp2` are full and
// `exp3` has one usable bit left and spends it on the fourth-word marker. `exp` bit 14 is
// `LR_CTX`, `exp3` bits 8-9 are `MM_VERIFY_MASK`, `exp3` bit 14 is the probe-only
// match-table size and `exp3` bit 15 marks a payload that carries `exp4`, so the word
// travels in the probe payload behind a bit no earlier writer could set - a probe run
// costs no rebuild and a three-word payload written before this word existed still decodes.

/// An **order-8** hashed context as one more mixer input, into the model's own counter
/// table (the six orders of `ORDERS_V3` are 1..=6, so this is the first context on the
/// lane that can see a whole short word).
pub const LONG_ORDER8: u16 = 0x0001;
/// The same at **order-12**.
pub const LONG_ORDER12: u16 = 0x0002;
/// A **word-prefix** context: the rolling hash of the current alphanumeric run joined
/// with the number of bytes into it. The two shipped word contexts are the run itself
/// (`word_hash`) and the run joined with the previous word (`word_pair`), and neither can
/// tell "`spe`" from "`spection`" where a prefix model can.
pub const WORD_POS: u16 = 0x0004;
/// A **sparse skip-gram**: the bytes at distance 2, 4 and 8 as one context. The shipped
/// sparse context is (-2,-3), the wide pair adds (1,2,4) and (2,5), the stride context is
/// (-8,-16) - the geometric ladder 2,4,8 was the one shape none of them had.
pub const SKIP_248: u16 = 0x0008;
/// An order-8 context in the **dedicated 2^22-slot table** `CmModel::t_long` instead of
/// the shared one: a long context hashes to a slot nothing else uses, so it cannot evict
/// the short orders that carry the block, and it costs 8 MiB instead of diluting a
/// 2^27-slot table.
pub const LONG_DED8: u16 = 0x0010;
/// The same for order-12, in the same 2^22-slot table.
pub const LONG_DED12: u16 = 0x0020;

/// A **finer state** inside the dedicated table (`exp4` bit 10): the slot grows from two
/// bytes to four and holds **two** count-based counters - the shipped one, and a second
/// that reads the same reciprocal table four steps later, so it converges to the same
/// place more slowly. The two are averaged in probability space when read.
///
/// Every one of method 91's four long contexts feeds the 12-bit `(p << 4) | count` slot
/// every other context uses, and its 4-bit count saturates after fifteen visits - at
/// which point the rate is frozen at 1/17 whatever the slot has seen since. `t_long` is
/// the one place where a slot is *revisited* far more often than a shared-table slot is
/// (2^22 slots against a 2^27-slot table), so it is the one table where a finer state
/// does not have to be paid for by 22 contexts: only the dedicated order-8 context reads
/// it. Probe-only, and the one layout of the four that had to move: it held bit 6 until
/// method 92's agreement stage took it on master, and [`long_layout`] reads that bit, so
/// leaving it here would have made method 92 allocate `t_fine` and code a different
/// stream. It sits above the shipped layouts now, at the first bit the word still has.
pub const LONG_FINE_PAIR: u16 = 0x0400;
/// The same idea along the other axis (`exp4` bit 7): **one** counter in the four-byte
/// slot, but a 20-bit visit count and a reciprocal table that keeps going to 1/257
/// instead of stopping at 1/17. Its first sixteen steps are `ADAPT_RECIP` exactly, so on
/// a cold slot it codes the byte method 91 codes - it can only differ where the slot has
/// been visited more than fifteen times.
pub const LONG_FINE_COUNT: u16 = 0x0080;
/// The same deeper count **at the model's own schedule** (`exp4` bit 9) instead of
/// `ADAPT_RECIP`'s: every other counter in the model reads the reciprocal table through
/// `sm_rate_off` (`-2` for `V29`, i.e. two steps faster), and the dedicated slot never
/// has. Probe-only, and built to separate the two changes: if the gain were the schedule
/// rather than the fourth byte, this arm would win. It does not - +2 B on `canterbury`
/// against [`LONG_FINE_COUNT`] at 2^27 - so the depth is what pays, and the shipped id
/// carries the strict extension instead.
pub const LONG_FINE_COUNT_MRATE: u16 = 0x0200;
/// The whole slot as **one 16-bit probability** (`exp4` bit 8), with no count nibble: four
/// times the resolution of the shipped 12-bit figure, at the same two bytes per slot. The
/// only finer layout that costs no memory at all, and the one that gives up the
/// count-based start to get there.
pub const LONG_FINE_PLAIN: u16 = 0x0100;
/// Every finer layout of the dedicated table: the three are alternatives, not
/// accumulations, and [`long_layout`] fixes the order they are honoured in.
const LONG_FINE: u16 = LONG_FINE_PAIR | LONG_FINE_COUNT | LONG_FINE_COUNT_MRATE | LONG_FINE_PLAIN;

/// Bits of `exp4` that add a mixer input to the model's own counter table. Each takes one
/// fixed slot of the probe window, in this order (`h_long[0]`, `h_long[1]`, the word
/// prefix, the skip-gram).
const LONG_SHARED: u16 = LONG_ORDER8 | LONG_ORDER12 | WORD_POS | SKIP_248;
/// Bits of `exp4` that read the dedicated `t_long` table (2^22 slots).
const LONG_DEDICATED: u16 = LONG_DED8 | LONG_DED12;
/// Slots of the probe window `exp4` claims: four shared-table inputs and two dedicated
/// ones, each at a fixed offset so any combination costs the same layout.
const LONG_WINDOW: usize = 6;
/// `exp3` bit 15 is the "a fourth switch word follows" marker, so `exp4` itself has bits
/// 0-5 assigned to the long contexts below, bit 6 to [`AGREE_APM`] and bits 7-9 to the
/// finer layouts of the dedicated table ([`LONG_FINE`]), with bit 10 the counter pair
/// that moved up when the agreement stage took 6. Bits 11 and above are unassigned, and a
/// payload may only carry what the decoder accepts ([`EXP4_ASSIGNED`]). [`long_layout`]
/// reads these bits, so one of them cannot also be a probe switch.
const EXP4_MASK: u16 = LONG_SHARED | LONG_DEDICATED;
/// `exp3` bit 15 marks a payload that carries a fourth switch word. `exp3` used to be
/// masked to `0x7fff`, so no payload written before this bit existed can have it set.
const EXP3_HAS_EXP4: u16 = 0x8000;

/// Slots of the dedicated long-context table (`exp4` bits 4/5): 2^22 slots of two bytes,
/// so 8 MiB - a tenth of the 2^27-slot pair table `ultra` allocates, and a figure
/// `model_bytes` prices exactly, which is what keeps the reader's budget honest.
const LONG_SLOTS: usize = 1 << 22;

/// Bytes [`LONG_SLOTS`] holds, for the writer's pool plan: method 91 allocates it on
/// top of every table `candidate_bytes` already prices, and a plan that left it out
/// would be optimistic by 8 MiB per block for the one lane that carries it.
pub const LONG_TABLE_BYTES: u64 = (LONG_SLOTS * 2) as u64;

// ------------------------------------------------ the model/match agreement stage
//
// The mixing stages every shipped lane carries key on the *match* (its length bucket or
// the byte it expects) or on the *partial byte*, and never on the one signal the first
// layer already produces about itself: whether its own decision points at the byte the
// match model is predicting, and how sure it is. `apm1`/`apm2` key on
// (previous byte, c0) and (c0); `apm3` on (match-length bucket, c0); `apm5` on the same
// bucket with the second layer's output; `apm_mb` on (the expected byte, c0). None of
// them can express "a long match is live and the model's own vote is the *other* way",
// which is exactly the disagreement the match model's linear confidence input (and the
// learned `MCONF` map) can only price in aggregate.

/// `exp4` bit 6: an SSE stage keyed on the **agreement between the model and the match
/// model**, and on the partial byte.
///
/// The key is one of three codes - `0` when no match prediction is live, `1` when the
/// first layer's own decision agrees with the bit the match model expects, `2` when it
/// disagrees - times the partial byte: [`AGREE_CTXS`] cells of 33 buckets, 50,688 B. `0` is
/// a cell of its own because the agreement is *undefined* without a match prediction, so
/// those bits code exactly as they would without the stage.
///
/// `p` is the *first layer's* output after `MIX2`'s two-mixer average, and `agree` is the
/// per-bit form of the byte-level question: "the first layer's argmax byte against the
/// byte the match model predicts". A full 8-bit argmax would need 255 mixer evaluations
/// per coded byte - the mixer's own input vector only exists for the bit being coded - so
/// the *decision* at the bit being coded, not the argmax byte, is what is compared. It is
/// the same information at a hundredth of the cost.
///
/// **Two of the three parts the stage was designed with were measured away**, and both
/// numbers are in an earlier benchmark / `_g8.csv`:
///
/// * **The confidence band is not in the key.** With `|stretch(p)| >> 8` in it - eight
///   log-odds bands, seventeen codes - the stage is worth +262 B pooled on method 91's
///   lane against +412 B for the three-code key on the same fifteen 1 MiB slices, i.e.
///   the band is not what is costing it, but it buys nothing either: `Apm::pp` already
///   indexes its 33 buckets along `stretch(pr)`, so banding `|p - 1/2|` as well splits one
///   calibration curve into eight, each learned from an eighth of the evidence.
/// * **The position decides the sign.** Refining the lane's *final* probability - the
///   shape the stage was built in first, and what `apm4`/`apm5` do to the second layer -
///   costs +412 B pooled; the same table as one more term in the *first layer's* weighted
///   sum, at [`AGREE_WEIGHT`], is worth **-318 B** at 2^20 match tables and **-548 B** at
///   2^24. That is where it ships, and it is where `apm3` and `apm_mb` sit: a term that
///   refines `p` and is then weighed with it, not a post-hoc correction of the blend.
pub const AGREE_APM: u16 = 0x0040;

/// Every bit of the fourth switch word the decoder accepts and the probe channel may
/// write: the long-context window, the agreement stage and the four finer layouts of the
/// dedicated table. Kept apart from [`EXP4_MASK`] because that one decides the *mixer
/// stride* (the six long-context input slots), which neither the agreement stage nor a
/// finer slot touches - the stage is an APM, not a mixer input, and the slot keeps its
/// index either way. [`long_layout`] reads [`LONG_FINE`] out of this word, so every bit
/// listed here is load-bearing twice.
const EXP4_ASSIGNED: u16 = EXP4_MASK | AGREE_APM | LONG_FINE | X86_MASK | X86_SECOND;

/// Cells of [`AGREE_APM`]: the three agreement codes crossed with the partial byte - no
/// match, agree, disagree. 768 cells of 33 two-byte buckets is 50,688 B, a third of what
/// `apm4` holds and an eighty-fifth of the 4.3 MiB `apm1` allocates under `sharp_apm`.
const AGREE_CTXS: usize = 3 * 256;

// ------------------------------------------- the x86-structure window (`exp4` 11-14)
//
// `binaries` is the largest non-media pot in the corpus set and the one place where the
// model codes bytes whose structure it knows nothing about. Four contexts derived from
// [`crate::x86ctx`] - a causal x86-64 length sweep over the bytes themselves, so a reader
// computes the same thing from the same archive and a block that is not code pays nothing
// it was not already paying - are offered here, one `exp4` bit each, and none of them has
// a method byte. They are *candidates*: the ladder compares payloads by length, and a
// block where one of them loses keeps the payload it already had.
//
// All four sit in one fixed four-slot window past the long-context window, so any
// combination costs the same layout and a sweep compares like with like. A slot whose
// precondition does not hold (there is no previous instruction yet; the byte is not inside
// a call operand) is written as **zero**, which is what the match-model and record slots
// already do - a zero input contributes nothing to the first layer's sum and leaves its
// weight untouched, where a stale or constant value would train it on noise.

/// `exp4` bit 11: the **instruction-role** context (candidate a).
///
/// `(role, column in the field, prefixes read, opcode byte)` hashed with the previous
/// byte. This is the one context on the lane that can tell a displacement from an opcode:
/// orders 1-6 see "the last six bytes", and a `mov`'s `disp32` and a `push`'s `imm32` are
/// the same bytes to them.
pub const X86_ROLE: u16 = 0x0800;

/// `exp4` bit 12: the **call-operand column** (candidate b).
///
/// Inside the four bytes after an `E8`/`E9`, the position in that operand crossed with the
/// byte at the same position of the *previous* site's operand. `BCJ` rewrote both into
/// absolute targets, whose four bytes are four different distributions, and the distance
/// back to the previous call is not a fixed offset, so no order-k context can see it.
pub const X86_CALLCOL: u16 = 0x1000;

/// `exp4` bit 13: the **region class** (candidate c).
///
/// The sweep's own leaky integral of bytes it could not place - an unassigned opcode, or a
/// run past the 15-byte instruction limit - bucketed into four classes and crossed with
/// the previous byte. Compiler output holds it at zero; data drives it up. That is the
/// section-boundary signal, and it is what a block that crosses out of `.text` into
/// resources needs.
pub const X86_REGION: u16 = 0x2000;

/// `exp4` bit 14: the **previous-instruction column** (candidate d).
///
/// The byte at `pos - prev_instruction_length`, crossed with this byte's role and the
/// previous byte. For two identical instruction sequences this offset is the *same* column
/// of the same instruction two or three instructions back, at a distance no fixed-lag
/// context in the model can express - the idea the column transform applies to a table,
/// applied to code.
pub const X86_ALIGN: u16 = 0x4000;

/// `exp4` bit 15: the **second-order instruction context**.
///
/// The role window above prices *one* instruction at a time: what field this byte is in,
/// how far into it, which opcode opened it. Every one of those four contexts is a function
/// of the instruction the byte belongs to and of the byte in front of it, and none of them
/// can see the instruction *before* - which is where the second-order structure lives: a
/// `mov` after a `call` is a different statement from a `mov` after a `mov`, an address
/// after a `call` and a constant after a `cmp` are two different four-byte fields, and the
/// operand size the prefixes imply decides the *shape* of the field that follows.
///
/// One bit, one slot, four candidates priced one at a time in the probe
/// (`the measurement log` §151): this word had exactly one bit left and a fourth six-slot
/// window does not exist, so the id names exactly one of them - [`x86b_kind`], fixed by
/// the id and by nothing else, so an archive carries no second switch for it.
pub const X86_SECOND: u16 = 0x8000;

/// Slots the second-order window claims: one, whichever candidate the id names. Kept
/// apart from [`X86_WINDOW`] because that constant is also the reserve the shipped x86
/// lanes subtract from the mixer's initial weight split - widening it would move the first
/// prediction of methods 97 and 99, i.e. change bytes an existing pin freezes.
const X86_SECOND_WINDOW: usize = 1;

/// Which second-order context an id names. These are not switch bits - there is no bit
/// left for a second one - so exactly one of them is reachable from any writer, and the
/// decoder reaches the same one through the method byte.
///
/// `0` is "none", which is what every lane that does not set [`X86_SECOND`] gets; the
/// shipped value is [`X86B_SHIPPED`], and the probe overrides it per process
/// (`CM_PROBE_X86B`) so four candidates can be priced in one build.
pub const X86B_OPCODE_BIGRAM: u8 = 1;
pub const X86B_OPSIZE: u8 = 2;
pub const X86B_FIELD: u8 = 3;
pub const X86B_BTB: u8 = 4;
/// The same slot carrying two of the three, because there is one bit and not three.
pub const X86B_OPSIZE_BIGRAM: u8 = 5;
pub const X86B_OPSIZE_FIELD: u8 = 6;
/// All three of them in the one slot.
pub const X86B_ALL_THREE: u8 = 7;

/// The three components of the second-order slot, each a pure function of what the sweep
/// knows about the byte about to be coded.
///
/// They are separate functions rather than one hash so that the *combination* the id names
/// is a choice of which of them to mix and not a second implementation: a lane that ships
/// two of them and a probe that priced them one at a time are the same arithmetic.
fn x86b_bigram(prev_op: u32, prev_op2: u32, first: u32, role: u32, col: u32, op: u32) -> u32 {
    ((0x2C1B_3E4D ^ prev_op ^ (prev_op2 << 8) ^ (first << 16) ^ (role << 17) ^ (col << 20))
        .wrapping_mul(0x0100_0193))
        ^ (op << 7).wrapping_mul(0xC2B2_AE35)
}

fn x86b_opsize(os: u32, role: u32, col: u32, op: u32, op_class: u32) -> u32 {
    ((0x7A31_D4C9 ^ os ^ (role << 3) ^ (col << 6) ^ (op << 9) ^ (op_class << 17))
        .wrapping_mul(0x0100_0193))
        ^ (os << 11).wrapping_mul(0x85EB_CA6B)
        ^ (op_class << 3).wrapping_mul(0x9E37_79B1)
}

fn x86b_field(field_sign: u32, kindf: u32, col: u32, op_class: u32) -> u32 {
    ((0x1B87_3F2B ^ kindf ^ (field_sign << 3) ^ (col << 6) ^ (op_class << 9))
        .wrapping_mul(0x0100_0193))
        ^ (field_sign << 13).wrapping_mul(0x6B43_9E2D)
}

fn x86b_btb(cc: u32, b: u32, op: u32, hi: u32) -> u32 {
    ((0x6F4A_2D19 ^ cc ^ (b << 3) ^ (op << 11) ^ (hi << 19)).wrapping_mul(0x0100_0193))
        ^ (b << 5).wrapping_mul(0x2545_F491)
}

fn x86b_mix2(a: u32, b: u32) -> u32 {
    (a.wrapping_mul(0x9E37_79B1) ^ b.rotate_left(13)).wrapping_mul(0x0100_0193)
}

fn x86b_mix3(a: u32, b: u32, c: u32) -> u32 {
    x86b_mix2(a, x86b_mix2(b, c))
}

/// The second-order context the lanes that set [`X86_SECOND`] ship with.
///
/// Zero until the probe has picked one: a build with this at `0` codes the second-order
/// slot as an all-zero input, i.e. exactly what a lane without the bit codes.
const X86B_SHIPPED: u8 = X86B_OPSIZE;

/// Entries in the branch-target cache candidate ([`X86B_BTB`]).
///
/// 4,096 four-byte targets, 16 KiB: small enough to be noise beside a 1 GiB counter table,
/// large enough that a call site's fingerprint is rarely evicted inside a 1 MiB slice, and
/// **declared** rather than hidden - a table that is allocated and not priced makes
/// `mem_bits_from_declared` divide the wrong figure.
const BTB_SLOTS: usize = 1 << 12;
pub const BTB_BYTES: u64 = (BTB_SLOTS * 4) as u64;

/// The fingerprint of the call site whose `E8`/`E9` opcode sits at `at`: the eight bytes
/// in front of it, or as many as the block has.
///
/// A function of bytes before `at` only, so the reader computes it while decoding the same
/// bytes - there is no address, no symbol table and no side channel in it. `std::hash` is
/// deliberately not used: the value has to be identical in every build that reads the
/// archive the same build wrote.
fn call_site_key(data: &[u8], at: usize) -> usize {
    let lo = at.saturating_sub(8);
    let mut h = 0x9E37_79B1u32;
    let mut i = lo;
    while i < at.min(data.len()) {
        h = (h ^ data[i] as u32).wrapping_mul(0x0100_0193);
        i += 1;
    }
    (h ^ 0x5BD1_E995) as usize
}

/// Slots the x86 window claims, one per bit, in bit order.
const X86_WINDOW: usize = 4;

/// Every x86-structure bit: the window is allocated once when any is set.
pub const X86_MASK: u16 = X86_ROLE | X86_CALLCOL | X86_REGION | X86_ALIGN;

// ------------------------------------------- the JSON member-value window
//
// `json`'s payload is its values: 82 % of method 96's 363,973 B body is the bytes between a
// member name's `:` and the end of that member's value (probe, a measurement probe, the
// `vals0` arm). The name-id transform already hands the model a one-byte identity for each
// member - `ids1` prices that identity at 526 B on a 1 MiB slice - but the id is only within
// the model's order-6 reach for the first few bytes of its value, and the values that are
// longer than that are exactly the ones a byte model can say nothing about: by the tenth
// byte of a 42-byte `notes` string the id is eight bytes behind it.
//
// So this window is keyed the way the x86 one is, on structure instead of code: two fixed
// slots whose hashes are functions of the *current member's id* and of how far into that
// member's value the byte being coded is. Causal by construction - the id and the value's
// prefix are bytes the reader has already decoded - so encoder and decoder compute the same
// thing from the same archive.
//
// It has **no switch bit**, and that is not an oversight: `exp` and `exp2` are full,
// `exp3` spends its last free bit on the fourth-word marker, and `exp4` is full to bit 15.
// So it is a `CmParams` field with the same standing as `sharp_apm` - probe-only through
// `CM_PROBE_JSONVAL` (see `probe_overrides`), and a *shipped* id would imply it the way
// method 97 implies its three x86 bits.

/// Slots the JSON value window claims, and the only two it will ever need: how far into the
/// value, and which value prefix.
const JSON_WINDOW: usize = 2;

/// Weight the stage's term carries in the first layer's weighted sum - `apm3`'s own
/// (`CmParams::BLEND[3]`), because it is the same kind of term: a calibration of the
/// match state that the mixer's linear confidence input cannot express.
const AGREE_WEIGHT: u32 = 2;

/// The same figure for a lane that asks for a **finer state** (`LONG_FINE_PAIR`,
/// `LONG_FINE_COUNT`): four bytes a slot, 16 MiB. Named so the writer's arm for method 94
/// charges the table it will really allocate - the memory arithmetic on this lane is the
/// part that cannot be approximate, because `mem_bits_from_declared` divides by it.
pub const LONG_TABLE_BYTES_FINE: u64 = (LONG_SLOTS * 4) as u64;

/// Which layout the dedicated long-context table uses, from the fourth switch word.
///
/// 0 is the shipped `(p12 << 4) | count` slot of method 91, two bytes; 1-3 are the finer
/// layouts above, four bytes each (3 is the one-byte-per-half exception: `LONG_FINE_PLAIN`
/// keeps the two-byte slot and only spends its bits differently). The three are mutually
/// exclusive by construction - a sweep sets one - and the order is fixed here rather than
/// where the slot is read, so an encoder that sets two of them still codes a stream its
/// own decoder reproduces.
const fn long_layout(exp4: u16) -> u8 {
    // A finer layout is only meaningful on top of the dedicated table itself.
    if exp4 & LONG_DEDICATED == 0 {
        return 0;
    }
    if exp4 & LONG_FINE_PAIR != 0 {
        1
    } else if exp4 & LONG_FINE_COUNT != 0 {
        2
    } else if exp4 & LONG_FINE_COUNT_MRATE != 0 {
        4
    } else if exp4 & LONG_FINE_PLAIN != 0 {
        3
    } else {
        0
    }
}

/// Bytes one slot of the dedicated table holds under `exp4`'s layout.
const fn long_slot_bytes(exp4: u16) -> u64 {
    match long_layout(exp4) {
        1 | 2 | 4 => 4,
        _ => 2,
    }
}

/// The reciprocal schedule the deeper count reads (`LONG_FINE_COUNT`).
///
/// `65536 / (count + 2)`: its first sixteen entries are [`ADAPT_RECIP`] to the digit, so
/// a slot visited fewer than sixteen times moves exactly as method 91's slot does, and
/// the count then keeps going to 255 (rate 1/257) instead of stopping at 1/17.
const LONG_RECIP: [i32; 256] = {
    let mut t = [0i32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = 65536 / (i as i32 + 2);
        i += 1;
    }
    t
};

/// The mixing experiments of an earlier sweep, on the last two switch bits the three words had
/// free (`exp` bit 14 and `exp3` bit 14; `exp3` bits 8-9 are [`MM_VERIFY_MASK`], and every
/// other bit of both words is a switch or a rate).
///
/// A **per-context mixer learning rate**: one saturating 8-bit visit counter per
/// mixer context, and a shift that is faster while a context is fresh and slower once
/// it is settled, instead of the one global `mixer_lr` every context shares.
///
/// `exp` bit 14. Every lower bit of `exp` is a model selector and 15 is above the
/// `0x7fff` the decoder accepts, so this was the last bit in the word. It was a
/// match-length SSE stage's until an earlier sweep priced both, and this one gave -2,692 B against
/// that stage's -201 B. A draft of this lane used `exp3` bit 14
/// instead, which made every bucket probe that carries `MM_PROBE_BIG` silently turn the
/// per-context rate on; the probe/lane equivalence test caught it.
pub const LR_CTX: u16 = 0x4000;

// `exp3` bit 15 is the fourth-switch-word marker (`EXP3_HAS_EXP4`), not a switch. A
// standalone match-length SSE stage - the seven mixer buckets crossed with the partial
// byte, blended into the first layer's average - was priced there twice: -201 B pooled on
// 81's lane in an earlier sweep, and -313/-301/-253/+34 B on 83/84/88/89 over fifteen 1 MiB slices
// in an earlier sweep, where the bucket lane's own `apm5` already keys on the same seven buckets.
// It was built as an `ultra` candidate twice and moved no container corpus either time, so
// the stage is gone and the bit belongs to `exp4`. The tables are in `the measurement log`
// §122.5 and an earlier benchmark; `combined_grid.py --grid g4` still
// prices a match-length stage against any future mixing change without a rebuild.

/// V24 state-pair with the sharpened mixer selector.
pub const METHOD_CM_TUNED_V25_STATE_PAIR: u8 = 62;
/// V24 state-pair, 2^24 match tables, sharpened mixer selector.
pub const METHOD_CM_TUNED_V25_PAIR_BM_STATE: u8 = 63;
/// Model V18 (V6 on count-pair counters): `[47][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V18_STATE: u8 = 47;
/// Model V22 (V7 on count-pair counters): `[52][uvar mem][stream]`.
///
/// V18 is the binary lane's counter scheme on V6's contexts; V7 is the same
/// contexts plus orders 8, 12 and 16. The two had never been combined, and on a
/// 4 MB slice of `cargo.exe` the counter scheme alone is worth more than the
/// depth (`V6` apm 3.324, `V7` apm 3.377, V18 3.427), so the pair is asked for
/// together here. V22 is the deep counterpart of V18, exactly as V21 is the
/// deep counterpart of the record lane.
pub const METHOD_CM_WIDE_V22_STATE: u8 = 52;
/// Model V19 (V10 on count-pair counters): `[48][uvar mem][uvar record][stream]`.
pub const METHOD_CM_RECORD_V19_STATE: u8 = 48;
/// Model V21 (V7's nine orders plus V10's three record contexts, on state
/// counters): `[51][uvar mem][uvar record][stream]`.
///
/// V7 reaches depth 16 and V10 reaches the record stride, and no model had both:
/// V10 carries V5's six orders, V7 has no record contexts. `kennedy.xls` is the
/// file where that matters - 13-byte records where the byte one record back is
/// worth 0.544 bits and the previous byte 2.777 - and the two lanes measured
/// 22,338 (record, six orders) and 21,198 (wide, no record) without ever being
/// asked together.
pub const METHOD_CM_DEEP_RECORD_V21: u8 = 51;
/// V11 plus two line-aligned contexts (method 53): the byte at the same column of the
/// previous line, and that byte paired with the one after it.
///
/// This is the variable-width counterpart of V10's fixed stride. A log line, a CSV row or a
/// JSONL record repeats its *shape* at whatever width it happens to be, so a fixed stride
/// of 13 or 16 - the values `detect_record` can find, and the ones worth 9.2 % on
/// `kennedy.xls` - cannot see it. The column is tracked at every byte boundary and derived
/// from bytes the decoder has already produced, so the context costs two hashes and two
/// mixer inputs and no payload field.
pub const METHOD_CM_LINE_V23: u8 = 53;

/// Probe-only sweep method: `[41][uvar exp][uvar mem][stream]`, see
/// [`CmParams::exp`]. No chooser ever emits it.
pub const METHOD_CM_EXPERIMENT: u8 = 41;

/// Model V20 (count-pair counters) primed with the tail of the previous block:
/// `[56][uvar dict id][uvar dict len][uvar mem][stream]`.
///
/// `METHOD_CM_DICT` (7) is the same idea but derives its model from the *caller's*
/// `CmParams`, which the container pins to `CmParams::wide()` because the method byte
/// carries no model id. That made the primed candidate compete against the weakest
/// text model instead of the one `ultra` actually picks: measured cold on 2 MiB of
/// enwik8, `CmParams::max()` is 573,967 B where V20-pair is 494,278 B, i.e. 16 %
/// behind. Priming recovers 6.26 % on a 2 MiB continuation, so on the wide model it
/// could never win - which is what "primed measured worse" was really measuring.
///
/// The block's `HISTORY` flag is still what puts it in a decode chain; this method
/// byte only says *how* the predecessor primed the model.
pub const METHOD_CM_DICT_PAIR: u8 = 56;

/// Longest record length the detector considers: `kennedy.xls` repeats at 13, CSV
/// rows are tens of bytes, so 4..=255 covers the cases worth the scan.
const RECORD_MAX: usize = 255;

/// Detect the record length of `data`: the offset with the most byte matches over
/// a window of at most `sample` bytes.
///
/// A match count is enough because a record model only pays when one offset
/// repeats *often*: `kennedy.xls` matches at 86.2 % for offset 13 and the runner-up
/// is far behind. An offset is looked for at all only if some offset clears a 20 %
/// hit rate, and the winner is then the *smallest* offset within 2 % of the best,
/// because every multiple of the true length scores nearly as well. A flat
/// distribution therefore reports "no record structure" (0) instead of a random
/// offset.
///
/// This ratio is the one `f64` in the module. It is encoder-only - the record length
/// travels in the payload, so no decoder calls this - and it uses nothing but IEEE-754
/// division, one multiply by a literal and a comparison: no libm, no transcendentals,
/// no rounding-mode dependence, hence the same offset wins on every platform. Keep it
/// to operations IEEE-754 pins; anything else would make the record length, and with it
/// the coded bytes, a property of the host's math library.
pub fn detect_record(data: &[u8], sample: usize) -> usize {
    let n = data.len().min(sample);
    if n < 512 {
        return 0;
    }
    let start = (data.len() - n) / 2;
    let w = &data[start..start + n];
    let mut rate = [0f64; RECORD_MAX + 1];
    let mut best = 0.0f64;
    for s in 4..=RECORD_MAX {
        if s >= n / 4 {
            break;
        }
        let mut hits = 0usize;
        for i in s..n {
            hits += (w[i] == w[i - s]) as usize;
        }
        rate[s] = hits as f64 / (n - s) as f64;
        if rate[s] > best {
            best = rate[s];
        }
    }
    if best < 0.20 {
        return 0;
    }
    // Every multiple of the true record length scores nearly as well (`kennedy.xls`
    // is 0.873 at 13, 0.868 at 26, 0.853 at 39), so the winner is the *smallest*
    // offset within 2 % of the best, not the best itself.
    for s in 4..=RECORD_MAX {
        if rate[s] >= best * 0.98 {
            return s;
        }
    }
    0
}

/// Encode with model V6 and the sharpened first SSE stage (method 36).
pub fn encode_wide_v6_apm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V6, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_WIDE_V6_APM)
}

/// Method 36's lane with the APM/SSE adaptation shift at 7 (method 102), see
/// [`METHOD_CM_WIDE_V6_APM7`].
///
/// One field differs from [`encode_wide_v6_apm_block`]. The method byte is the parameter
/// set - `params_for_method` rebuilds the same 7 from the id on the decode side - so the
/// payload has no field for it and every other byte of the stream comes from the same code.
pub fn encode_wide_v6_apm7_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V6, mem);
    p.sharp_apm = true;
    p.apm_rate = 7;
    encode_body(data, &p, METHOD_CM_WIDE_V6_APM7)
}

/// Encode with model V7 and the sharpened first SSE stage (method 37).
pub fn encode_wide_v7_apm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V7, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_WIDE_V7_APM)
}

/// Encode with model V5 and the sharpened first SSE stage (method 34).
pub fn encode_tuned_v5_apm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V5, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_TUNED_V5_APM)
}

/// Encode with model V14: V10's record contexts with the fast-start mixer, with a
/// record length the caller already detected (method 43).
pub fn encode_record_v14_apm_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut p = adaptive_params(Model::V14, mem);
    p.record = record;
    p.sharp_apm = true;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_RECORD_V14_APM);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    encode_stream(data, &p, &mut out);
    out
}

/// Encode with model V16: V10's record contexts with the three-phase warm-up (method 45).
pub fn encode_record_v16_apm_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut p = adaptive_params(Model::V16, mem);
    p.record = record;
    p.sharp_apm = true;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_RECORD_V16_APM);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    encode_stream(data, &p, &mut out);
    out
}

/// Encode with model V20 (method 49): V17's contexts, both counters in one slot.
pub fn encode_tuned_v20_pair_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V20, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_TUNED_V20_PAIR)
}

/// Model V11 with state counters, pair mode and the extra block table - the
/// configuration the probe lane found (`exp = 16 | 64 | 256`), kept as a method so
/// the decoder can reproduce it without the probe's 2^26 ceiling.
pub fn encode_tuned_v24_state_pair_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = V24_EXP;
    encode_body(data, &p, METHOD_CM_TUNED_V24_STATE_PAIR)
}

/// V20-pair with 2^24 match slots: the same model as
/// [`encode_tuned_v20_pair_block`] with the tables the long-range repeats need.
pub fn encode_tuned_v20_pair_bm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V20, mem);
    p.sharp_apm = true;
    p.big_match = true;
    encode_body(data, &p, METHOD_CM_TUNED_V20_PAIR_BM)
}

/// V24 state-pair with 2^24 match slots; the text lane of the ratio profiles.
pub fn encode_tuned_v24_pair_bm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = V24_EXP;
    p.big_match = true;
    encode_body(data, &p, METHOD_CM_TUNED_V24_PAIR_BM)
}

/// V24 state-pair with the sharpened mixer selector (method 62).
pub fn encode_tuned_v25_state_pair_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = V24_EXP | SELECTOR_EXP;
    encode_body(data, &p, METHOD_CM_TUNED_V25_STATE_PAIR)
}

/// V23's line-aligned contexts with the sharpened mixer selector (method 64).
pub const METHOD_CM_TUNED_V25_LINE: u8 = 64;

/// V23 plus the sharpened mixer selector (method 64).
pub fn encode_tuned_v25_line_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V23, mem);
    p.sharp_apm = true;
    p.exp |= SELECTOR_EXP;
    encode_body(data, &p, METHOD_CM_TUNED_V25_LINE)
}

/// V24 state-pair, 2^24 match slots, sharpened mixer selector (method 63).
pub fn encode_tuned_v25_state_pair_bm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = V24_EXP | SELECTOR_EXP;
    p.big_match = true;
    encode_body(data, &p, METHOD_CM_TUNED_V25_PAIR_BM_STATE)
}

/// V23's line-aligned contexts with the sharpened selector *and* the second mixer
/// layer (method 68). The line lane is what wins the line-structured corpora, so the
/// layer has to reach it for the change to show up in an archive at all.
pub const METHOD_CM_LINE_LAYER: u8 = 68;

/// The line lane with the second mixer layer *and* the 2^24 match tables (method 75):
/// the same lesson as [`METHOD_CM_SECOND_LAYER_BM`].
pub const METHOD_CM_LINE_LAYER_BM: u8 = 75;
/// V26 plus the **indirect model** (method 69): two more contexts that code
/// `(context, the byte that last followed it)` instead of the context itself, one on
/// the order-2 hash and one on the order-4 hash, with a 2^16-slot table of remembered
/// bytes (`exp2` bit 4).
///
/// This is the "indirect" model of the PAQ line, and it is the strongest single
/// feature the round-107 sweep found on *structured* data, where a context is
/// ambiguous by nature (`",` + digit" says nothing about which field follows):
///
/// | 4 MiB slice | V26 | V26+indirect | delta |
/// |---|---:|---:|---:|
/// | `csv` | 440,475 | **427,650** | **-2.91 %** |
/// | `tree` | 537,353 | **530,112** | **-1.35 %** |
/// | `json` | 377,584 | **374,486** | **-0.82 %** |
/// | `enwik8` | 965,821 | **964,512** | -0.14 % |
///
/// A two-byte history (`exp2` bit 8) and two more sparse contexts (bit 5) measured
/// neutral-to-worse on all four and are not offered.
pub const METHOD_CM_V27_INDIRECT: u8 = 69;
/// The V25 line lane plus the **indirect model** (method 70): V23's contexts and the
/// sharpened selector, with the two "what last followed this context" inputs added.
///
/// Indirect never measured worse on any lane it was added to, and the line lane is the
/// one that wins the structured corpora, so this is where it pays the most. On 2 MiB
/// slices at 2^26, plain V23 against V23+indirect: `json` **-0.92 %**, a source tree
/// **-0.81 %**, `csv` -0.09 %; on the pair lane (`V20`): `csv` **-2.31 %**, `json`
/// -0.78 %, tree -0.40 %; on V26's plain counters: `csv` **-2.91 %**, tree -1.35 %.
pub const METHOD_CM_LINE_IND: u8 = 70;
/// The line lane over a **column-transposed** table (method 71): the block is permuted
/// column by column first (filter id 7), which is a permutation and not a lossy
/// transform, and the stream that reaches the model is the column-major one.
///
/// Measured on a 2 MiB csv slice with 11 fixed columns: 207,233 -> **203,625 B
/// (-1.74 %)** and 4.86 -> 3.30 s, because a column of dates is a run. The transform
/// declines when the lines do not all carry the same number of commas, so a block that
/// is not a table never takes this path; the payload stores the column count in its
/// stream (first byte), which is why the decoder can undo it without a header field.
pub const METHOD_CM_COLUMN: u8 = 71;

/// The line lane on merged pair counters plus the indirect model (method 78).
///
/// Method 70's contexts and switches with [`Model::V29`]'s counter scheme: the counters
/// live in the 32-bit `(state, p12, count)` slot V20/V24 use instead of the two-byte
/// probability table, so the same seventeen mixer inputs are read through a
/// per-group `StateMap` blended with a plain probability. See
/// [`encode_line_pair_block`] for the measurement that promoted it.
pub const METHOD_CM_LINE_PAIR: u8 = 78;

/// Method 78's lane with the **continuing** match model: `[uvar mem][stream]`, model
/// `V29`, the same two switch words, and a match model that keeps its pointer (see
/// [`encode_line_pair_mm_block`]).
pub const METHOD_CM_LINE_PAIR_MM: u8 = 80;
/// Method 74's lane with the **continuing** match model.
///
/// 80 is the line lane's twin and this is the second-layer lane's, because they are the
/// two lanes the ultra ladder actually wins blocks with: 80 on the text and source-tree
/// corpora, 81 on `binaries`, where a 15 MiB block of executables is not line-structured
/// and V11's nine orders on the merged pair slot beat the line contexts. Same pair of
/// tables as 74 (2^24 slots, declared in the byte exactly as 74/75 declare theirs).
pub const METHOD_CM_SECOND_LAYER_BM_MM: u8 = 81;
/// The line lane on merged pair counters with the four switches no shipped method byte
/// could set (method 82): method 78's contexts, counter scheme and selector, plus `exp2`
/// bit 7 (the byte in the same column one and two lines back), bit 12 (a second
/// first-layer mixer over the same input vector, averaged with the first one), bit 14 (the
/// indirect *word* model: the byte that last followed each complete word, keyed by the
/// word hash) and bit 13 (a learned match confidence - a state map keyed on the
/// match-length bucket, the expected bit and the bit position, in place of `match_conf`).
///
/// All four were built for the round-107 probe sweep and none had a method byte, so the
/// ladder could not offer them: bit 7 had been measured once on the *V26* lane, which has
/// no line tracker, and lost 0.04-0.21 % - and on a line model its two-lines-back context
/// was `data[col]` until an earlier sweep maintained `prev2_line_start` there. Measured on 1 MiB
/// middle slices at 2^27 against method 78, whole slice as one block:
///
/// | slice | m78 | m82 | delta |
/// |---|---:|---:|---:|
/// | `canterbury` | 144,753 | **142,885** | **-1.29 %** |
/// | `tree` | 149,409 | **146,712** | **-1.81 %** |
/// | `enwik8` | 246,960 | **244,886** | -0.84 % |
/// | `silesia` | 244,672 | **243,754** | -0.38 % |
/// | `json` | 91,741 | **91,506** | -0.26 % |
/// | `csv` | 109,588 | **109,337** | -0.23 % |
/// | `logs` | 66,278 | **66,150** | -0.19 % |
/// | `versioned` | 84,834 | **84,719** | -0.14 % |
///
/// Every one of the eight is smaller, which is why it is a candidate compared by size at
/// `ultra` and not a replacement: at the container it moves six of twelve corpora
/// (`canterbury` -1.22 %, `tree` -1.73 %, `smallfiles` -1.77 %, `binaries` -0.52 %,
/// `enwik8` -0.39 %, `silesia` -0.20 %) and leaves the rest byte-identical.
pub const METHOD_CM_LINE_COL: u8 = 82;

/// The switches method 82 implies: the indirect model (bit 4), the column contexts
/// (bit 7), the second first-layer mixer (bit 12), the learned match confidence (bit 13)
/// and the indirect word model (bit 14).
const LINE_COL_EXP2: u16 = 0x10 | 0x80 | 0x1000 | 0x2000 | 0x4000;

/// Method 82's lane with the **continuing** match model (method 83): `[uvar mem][stream]`,
/// model `V29`, the selector in `exp`, 82's five switch bits in `exp2` and the two
/// continuing-match bits in `exp3`.
///
/// The ladder grew 80 (78 + continuing match) and 82 (78 + the four probe switches) as
/// separate candidates, so every block had to choose between the match model and the
/// switches and no payload had both. They stack: on 1 MiB middle slices at 2^27, whole
/// slice as one block, against 78 and against both of its own parents -
///
/// | slice | 78 | 80 | 82 | **83** |
/// |---|---:|---:|---:|---:|
/// | `tree` | 168,986 | 165,868 | 166,213 | **163,384** |
/// | `binaries` | 312,372 | 310,376 | 305,996 | **304,030** |
/// | `canterbury` | 144,753 | 143,811 | 142,887 | **142,094** |
/// | `enwik8` | 246,960 | 245,811 | 244,888 | **243,838** |
/// | `json` | 91,741 | 91,834 | 91,508 | **91,572** |
/// | `csv` | 109,588 | 109,704 | 109,339 | **109,403** |
/// | `logs` | 66,278 | 66,189 | 66,152 | **66,054** |
///
/// 83 is smaller than *both* 80 and 82 on all seven and -1.78 % pooled against 78, so it
/// is offered beside them and the ladder's compare-by-size drops whichever loses. `json`
/// and `csv` are the two where 82 is still the winner on a slice: 83 is 64 and 64 bytes
/// larger there, which is why this is a candidate and not a replacement.
pub const METHOD_CM_LINE_COL_MM: u8 = 83;

/// The switches method 84 adds to [`LINE_COL_EXP2`]: two more sparse contexts (bit 5,
/// the `(1,2,4)` triple and the `(2,5)` pair) and the two-byte history of the indirect
/// model (bit 8, `ind16`). Neither has a table of its own beyond `ind16`'s 2 x 2^16
/// slots, and both were measured-only bits before this id.
const LINE_COL_MM_WIDE_EXP2: u16 = LINE_COL_EXP2 | 0x20 | 0x100;

/// Method 83's lane with the two probe switches 82 and 83 leave unset (method 84):
/// `[uvar mem][stream]`, model `V29`, 83's `exp`, `exp2` plus bits 5 and 8, and 83's two
/// continuing-match bits in `exp3`.
///
/// The round-139 sweep (§117.4 of `the measurement log`) priced every switch the probe
/// channel carries on method 83's lane and this pair was the largest single number it
/// produced anywhere: `-0.451 %` pooled over the same seven 1 MiB middle slices at 2^27,
/// whole slice as one block, and **-1.357 %** on `binaries`.
///
/// | slice | 83 | **84** | delta |
/// |---|---:|---:|---:|
/// | `binaries` | 304,030 | **299,905** | **-1.357 %** |
/// | `logs` | 66,054 | **65,788** | -0.403 % |
/// | `json` | 91,572 | **91,397** | -0.191 % |
/// | `csv` | 109,403 | **109,200** | -0.186 % |
/// | `enwik8` | 243,838 | **243,602** | -0.097 % |
/// | `canterbury` | 142,094 | **142,025** | -0.049 % |
/// | `tree` | 163,384 | 163,402 | **+0.011 %** |
/// | pooled | 1,120,375 | **1,115,319** | **-0.451 %** |
///
/// Six of seven slices win and one loses by 18 bytes, which is why this is a candidate
/// beside 83 and not a replacement: the ladder compares by size, so the one corpus it
/// costs keeps the payload it already had.
pub const METHOD_CM_LINE_COL_MM_WIDE: u8 = 84;

/// Method 88: method 84's lane with the **per-context mixer learning rate**
/// ([`LR_CTX`]) - the one mixing-stage change an earlier sweep priced that moves every corpus
/// the right way. Same model, same counters, same contexts, same SSE stages, same
/// switch words; the only difference is the shift the mixer's weight update uses, which
/// is now a function of how many times *that* context has been coded instead of one
/// global 12 for the whole block.
///
/// Why a per-context rate beats a better global one, measured: on the seven 1 MiB
/// middle slices at 2^27 a plain global sweep says 12 is already the optimum - 11 costs
/// **+2,903 B** pooled and 13 costs **+3,597 B** - so the gain cannot come from moving
/// the number. It comes from the *spread*: a context being coded for the first time
/// still holds weights at `1/n` and wants a long step, while one that has seen hundreds
/// of bits has settled and the rest of its error is noise.
///
/// | slice | 84 | **88** | delta |
/// |---|---:|---:|---:|
/// | `enwik8` | 243,602 | **242,809** | -0.326 % |
/// | `tree` | 143,231 | **142,776** | -0.318 % |
/// | `binaries` | 299,905 | **299,210** | -0.232 % |
/// | `canterbury` | 142,025 | **141,729** | -0.208 % |
/// | `logs` | 65,788 | **65,652** | -0.207 % |
/// | `csv` | 109,200 | **109,008** | -0.176 % |
/// | `json` | 91,397 | **91,247** | -0.164 % |
/// | pooled | 1,095,148 | **1,092,431** | **-0.248 %** |
///
/// Seven of seven slices smaller, which is why this is a candidate beside 84 and not a
/// replacement: the ladder compares by size, so a block where 84 still wins keeps 84's
/// payload and no corpus can grow. At the container four of thirteen shrink with this
/// lane offered (`enwik8` -2,736, `tree` -443, `canterbury` -336, `silesia` -334), nine
/// are byte-identical and none grows.
pub const METHOD_CM_LINE_COL_MM_WIDE_LR: u8 = 88;

/// The per-context learning-rate schedule method 88 ships: `(fast step's knee, slow
/// step's knee, cool knee)` in visits per mixer context.
///
/// Measured on the seven 1 MiB slices at 2^27, pooled against method 84's one global
/// rate (negative is smaller):
///
/// | schedule (w1, w2, cool) | pooled |
/// |---|---:|
/// | (**16**, 255, 255) | **-2,717** |
/// | (4, 255, 255) | -2,467 |
/// | (4, 64, 255) | -2,092 |
/// | (4, 16, 255) | -1,494 |
/// | (0, 0, 255) - control, cool only | -213 |
///
/// So the shape is monotone in the visit count and every knee matters: a context's first
/// 16 coded bits want the long step, the next 239 want one shift less, and a context that
/// has saturated its counter wants one shift less than the shipped rate. `cool = 255` is
/// reachable because the counter saturates there, which is why the third knee is also the
/// counter's ceiling rather than an arbitrary number.
const LR_CTX_SCHED: (u32, u32, u32) = (16, 255, 255);

/// Apply the per-context learning rate's schedule when the bit is set.
///
/// One function for every caller, for the reason an earlier sweep exists (`method_big_match`):
/// the encoder's builder and the decoder's reconstruction are two places, and a lane that
/// is described in only one of them writes payloads its own reader cannot reproduce. It
/// takes the *bit* rather than a method byte because it has two kinds of caller - the
/// shipped id table ([`params_for_method`]) and the probe channel, where [`LR_CTX`] is a
/// switch word bit and a row labelled with it has to mean what method 88 means. A
/// parameter set that does not carry the schedule is left exactly as it was.
fn apply_lr_ctx_sched(p: &mut CmParams, lr_ctx: bool) {
    if lr_ctx {
        let (w1, w2, cool) = LR_CTX_SCHED;
        p.lr_warm1 = w1;
        p.lr_warm2 = w2;
        p.lr_cool = cool;
    }
}

/// The switches method 88 implies: method 84's two words, the first with [`LR_CTX`].
///
/// The schedule itself is *not* in the payload - it is a constant, like `mixer_lr` and
/// `apm_rate`, because it is decoder behaviour and has to be the same on both sides.
/// That is exactly why it needs a method byte: a decoder built before this id cannot
/// reproduce it.
const LINE_COL_MM_WIDE_EXP3: u16 = MM_CONTINUE | MM_CONTINUE2;

/// Method 88's first word: 84's, plus the per-context learning rate.
const LINE_COL_MM_WIDE_LR_EXP: u16 = SELECTOR_EXP | LR_CTX;

/// Method 82's lane over a block whose per-record date column was replaced by its
/// second-deltas (method 87).
///
/// The model is method 82's - same contexts, same counters, same five switch bits - over
/// the bytes [`crate::recdate::encode`] produces instead of the block. Everything the lane
/// knows about a line still holds; what is gone is the 20-byte date text, which is 11 bytes
/// more per line than the fixed-width delta that carries the same series.
///
/// Why 82 and not 78: it is the lane that wins `csv` in the first place. On the whole
/// corpus at 2^27, 78 codes it to 518,156 B and 82 to 517,540, so pairing the transform
/// with 82 compares it against the best payload `csv` already has.
///
/// Why a method byte and not a filter: §5.2 is explicit that a delta predictor is a model
/// of the stream, not a reversible byte transform, because it needs the block's first
/// timestamp and the field's offset as state and an inverse that walks line by line. The
/// payload is `[87][uvar mem][uvar delta_len][uvar first_secs][uvar off][stream]`.
/// `delta_len` is the transformed body's length (a contraction whose size the reader cannot
/// derive from the block's) and the other two are [`crate::recdate::Layout`].
///
/// Measured at `ultra` on an earlier benchmark, two numbers for two questions. Through
/// one method-82 lane at 2^27 over the whole 5,036,036 B corpus: 517,540 B untransformed,
/// **508,298 B** with the dates replaced by 9-digit deltas, -9,242 B (-1.79 %), header
/// inside that - the mechanism works. At the container the archive goes 510,736 ->
/// **508,529 B, -2,207 B (-0.432 %)**, which is the smaller number because 510,736 was
/// never a method-82 payload: the block's shipped payload was already better than 82 could
/// code it to, so most of the transform's advantage over *82* had been banked by another
/// lane. A block whose dates do not sit at one offset, or are not monotone, or whose date is
/// at the head of the line (method 79's shape) declines here and returns a stored payload.
pub const METHOD_CM_LINE_COL_TS: u8 = 87;

/// The line-col lane over the block's per-record date deltas (method 87). Declines -
/// returns a stored payload - when the block is not a dated delimited table.
pub fn encode_line_col_ts_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    let Some((stream, l)) = crate::recdate::encode(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_EXP2;
    let p = &p.clamped();
    let mut out = Vec::with_capacity(stream.len() / 3 + 32);
    out.push(METHOD_CM_LINE_COL_TS);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // The transformed body is shorter than the block and the reader cannot derive it
    // from the block's length, exactly as method 71's transposed body cannot.
    crate::varint::write_varint(&mut out, stream.len() as u64);
    crate::varint::write_varint(&mut out, l.first);
    crate::varint::write_varint(&mut out, l.off as u64);
    let body_start = out.len();
    encode_stream(&stream, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// Method 85: method 80's lane with a [`MATCH_BUCKET`]-way bucket at 2^24 match slots
/// ([`encode_line_pair_mm_bucket_block`]).
///
/// Two changes to 80's match model and nothing else. The table is the 2^24 pair 74/81
/// already declare - the line lane was the one pair lane pinned at 2^20, which costs
/// -0.29 % on `enwik8` and -0.19 % on `silesia` on its own. And the table is read as
/// buckets of four, so the model follows the *longest* of the four most recent
/// occurrences of the six-byte context instead of the most recent one.
pub const METHOD_CM_LINE_PAIR_BM_BUCKET: u8 = 85;
/// Method 85 with 80's 2^20 match tables instead of the 2^24 pair
/// ([`encode_line_pair_mm_bucket_small_block`]).
///
/// The pair exists for the same reason 74/75 and 80/81 do: the table a block can afford
/// is a function of its length, and a method byte has to name one. `ultra` offers 83 on
/// the blocks of 8 MiB and up and 86 below, so a block gets the bucket either way and the
/// pool plan's charge - which prices a 2^24 pair exactly where the block is 8 MiB or
/// larger - stays exact in both cases.
pub const METHOD_CM_LINE_PAIR_BUCKET: u8 = 86;

/// The long-context word method 91 adds to method 84's lane: `exp4` bit 4 (the
/// dedicated order-8 context, a 2^22-slot table of its own), bit 0 (the same order-8
/// context through the shared counter table), bit 3 (the (2,4,8) skip-gram) and bit 2
/// (the word-prefix context).
///
/// Order-12 is *not* here, and that is the one number in the sweep that argued with
/// the others: the shared order-12 context is worth -658 B on a 1 MiB `tree` slice but
/// costs +41 B on `enwik8` and +210 B on `canterbury`, and every combination carrying
/// it lost to the same combination without it (an earlier sweep, §119.5).
const LINE_COL_MM_WIDE_LONG_EXP4: u16 = LONG_DED8 | LONG_ORDER8 | SKIP_248 | WORD_POS;

/// Method 84's lane plus four long contexts (method 91): the *fourth* probe switch word's
/// surviving bits, as one more id.
///
/// Method 84 is the lane `ultra` wins the text and source-tree corpora with and it carries
/// no context longer than order 6: [`Model::V29`]'s orders are 1..=6 and the only
/// longer-range information any payload can reach is the 6-byte match model. Three features
/// (six bits) were built for the round-16 sweep; four of the six bits are here, all as extra
/// mixer inputs on the same model, the same pair counters and the same switch groups as 84:
///
/// * an **order-8** context in a table of its own (`t_long`, 2^22 slots, 8 MiB - `exp4`
///   bit 4), plus the same context through the shared counter table (bit 0). The
///   dedicated table is what makes it pay: hashed into a 2^27-slot table that six short
///   orders also own, the same context measured -0.075 % on `canterbury`; in a table that
///   nothing else indexes, -0.149 %.
/// * a **word-prefix** context (`exp4` bit 2): the current alphanumeric run joined with how
///   many bytes into it the model is. The two word contexts every `V29` lane carries are the
///   run itself and the run joined with the previous word; neither can tell `spe` at offset
///   3 from `spe` at offset 9, and this one is worth -0.052 % inside the set (-182 B
///   `canterbury`, -198 B `enwik8`, -109 B `tree`, -57 B `silesia`, -63 B `binaries`).
/// * a **sparse skip-gram** of the bytes at distance 2, 4 and 8 (`exp4` bit 3), the one
///   shape in the geometric ladder none of the shipped sparse contexts has. Alone it is a
///   wash on text and -0.32 % on `binaries` / -0.44 % on `json`.
///
/// Measured on 1 MiB middle slices at 2^27, whole slice as one block, against 84:
///
/// | slice | 84 | **91** | delta |
/// |---|---:|---:|---:|
/// | `canterbury` | 142,025 | **141,670** | **-0.250 %** |
/// | `enwik8` | 243,602 | **243,462** | -0.057 % |
/// | `silesia` | 243,354 | **243,081** | **-0.112 %** |
/// | `tree` | 143,231 | **142,847** | -0.268 % |
/// | `binaries` | 299,905 | **298,615** | **-0.430 %** |
/// | `json` | 91,397 | **90,859** | **-0.589 %** |
/// | pooled | 1,163,514 | **1,160,534** | **-0.256 %** |
///
/// Every one of the six is smaller, which is why this is a candidate beside 84 and not a
/// replacement: the ladder compares by size, so a block where it does not win keeps the
/// payload it had, whether 84 or the round-17 combined lane (89) wrote it. `the measurement log` §119 has the container series and the rejected
/// combinations - order-12 was the largest of them and is probe-only.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG: u8 = 91;

/// The fourth switch word method 92 is: 91's, plus [`AGREE_APM`]. Nothing else moves, so
/// the two ids differ in exactly one stage.
const LINE_COL_MM_WIDE_LONG_AGREE_EXP4: u16 = LINE_COL_MM_WIDE_LONG_EXP4 | AGREE_APM;

/// Method 91's lane plus the **agreement stage** ([`AGREE_APM`]): one SSE stage keyed on
/// whether the first layer's own decision agrees with the bit the match model expects,
/// crossed with the partial byte.
///
/// The signal is the one no shipped mixing stage uses: not the match (its length bucket
/// or the byte it expects) and not the partial byte, but whether the model's own decision
/// agrees with the match model's. Measured on 91's lane over the fifteen 1 MiB middle
/// slices at 2^27 (`combined_grid.py --grid g7` and `--grid g8`,
/// an earlier benchmark, `_g8.csv`), against 91:
///
/// | slice | 91 | **92** | delta |
/// |---|---:|---:|---:|
/// | `binaries` | 298,605 | **298,451** | **-154** |
/// | `enwik8` | 243,452 | **243,413** | -39 |
/// | `tree` | 142,837 | **142,791** | -46 |
/// | `smallfiles` | 50,968 | **50,933** | -35 |
/// | `big9` | 245,289 | **245,261** | -28 |
/// | `manymem` | 2,165 | **2,151** | -14 |
/// | `logs` | 65,412 | **65,404** | -8 |
/// | `json` | 90,849 | **90,843** | -6 |
/// | `versioned` | 84,696 | **84,691** | -5 |
/// | `media` | 1,011,981 | **1,011,980** | -1 |
/// | `csv` | 108,810 | 108,812 | +2 |
/// | `silesia` | 243,071 | 243,080 | +9 |
/// | `canterbury` | 141,660 | 141,667 | +7 |
/// | `bigrand`, `random` | — | byte-identical | 0 |
/// | **pooled** | **4,831,313** | **4,830,995** | **-318 (-0.007 %)** |
///
/// and at the 2^24 match tables a block of 8 MiB and up runs: -548 B pooled, `binaries`
/// -152. Three of the fifteen slices are larger, by 2-9 B, which is the shape of a
/// candidate and not a replacement: the ladder compares payloads by size and keeps the
/// smaller, so a block where 92 does not win keeps the payload 91 wrote.
///
/// At the container's own geometry - an **8 MiB** middle slice of `binaries` at 2^24
/// counter and match tables, which is what `ultra` gives a block of that size - 91 codes
/// 2,469,584 B and 92 **2,468,697 B, -887 (-0.036 %)**: the gain grows with the block, as
/// a table that converges over 8 MiB rather than 1 MiB should. And it lands there: at the
/// container `binaries` goes **4,048,325 -> 4,046,479 (-1,846, -0.046 %)** while `big9`,
/// `canterbury`, `bigrand` and `tiny` are byte-identical. 92 replaces 91 only where it is
/// smaller, and `binaries` is the corpus where that lane wins blocks at all;
/// `the measurement log` §123.2 has the table and the state of the series.
///
/// Cost: 50,688 B of table (only on a block that runs the lane), one indexed read and two
/// writes per coded bit while a match is live, and one more pair-lane pass per block that
/// the line-column trial admits - `ultra`'s twentieth candidate.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE: u8 = 92;

/// Method 91's lane with a **finer state** in its dedicated table (method 94): the same
/// four long contexts, the same four switch words, the same `V29` model and the same
/// counter scheme everywhere else - and `t_long`'s slot grown from two bytes to four so
/// its visit count keeps counting past fifteen.
///
/// The one number that argues for it: `t_long` is the only table on this lane whose slots
/// are revisited at a rate its 4-bit count cannot describe. The shared table is 2^27 slots
/// for a block of at most 64 MiB, so a slot there is written a handful of times; `t_long`
/// is 2^22 slots that one input alone indexes, so a slot there is written *sixteen* times
/// in an 8 MiB block and a hundred and more in a 64 MiB one. After fifteen visits the
/// shipped slot's rate is frozen at 1/17 whatever the slot has seen since, which is the
/// one place in the model where a settled context cannot settle. The finer slot carries
/// its count into a reciprocal table that runs to 1/257: its first sixteen steps are
/// `ADAPT_RECIP` exactly, so a cold slot codes the byte 91 codes and the two ids differ
/// only where a slot has been visited more than fifteen times.
///
/// Measured on 1 MiB middle slices at 2^27 (coded body, seven corpora) at -0.012 %, on 4 MiB
/// ones at -0.016 %, and on the container at -528 B over the thirteen corpora: `json`
/// -178, `tree` -160, `smallfiles` -133, `binaries` -31, `canterbury` -26, the other eight
/// byte-identical, none larger. The container realizes a sixth of the slices' share because
/// the ladder, not the table, decides which blocks reach it (`the measurement log` §123).
///
/// Cost: 8 MiB more per pass (16 MiB against 8), charged in the declared figure, in
/// `LONG_TABLE_BYTES_FINE`, in the pool plan's arm and in `mem_bits_from_declared`'s
/// constant term - the four places that have to agree or the payload decodes to the wrong
/// It is id **94**, and it lost two id races rather than one: the lane was measured first
/// as 92 and the model-vs-match agreement stage reached master under that number; it was
/// renumbered to 93 and re-measured against the agreement stage, and the log-template lane
/// (`METHOD_CM_LINE_TS_TPL`, `logs` -8.906 %) landed 93 while that measurement was running.
/// All three stack, because they are three different stages of the same model - an APM on
/// `exp4` bit 6, a body transform on the container, and the slot width on bit 7 - so this
/// lane was re-measured *with both of them underneath it* before it landed.
/// `the measurement log` §128 has the container table.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE: u8 = 94;

/// The switches method 94 implies: 91's four long-context bits plus the finer layout of the
/// table they read (`exp4` bit 7, which neither 92's agreement stage nor 93's body template
/// touches).
const LINE_COL_MM_WIDE_LONG_FINE_EXP4: u16 = LINE_COL_MM_WIDE_LONG_EXP4 | LONG_FINE_COUNT;

/// The switches method 97 implies: **method 92's** fourth word plus **three** of the four
/// x86-structure inputs - the instruction role (bit 11), the call-operand column (bit 12)
/// and the previous-instruction column (bit 14).
///
/// It is 92's word and not 94's because the agreement stage **stacks** with the window:
/// `94 + x86` reads -2.795 % pooled on the seven slices and `92 + x86` reads **-2.852 %**,
/// 1,119 B better and smaller on six of the seven. That also matters for the ladder rather
/// than only for the arithmetic - `blockdump` says the block `binaries` ships is method 92,
/// so a 97 built on 94's word would have to out-gain the agreement stage before it could
/// win anything at all.
///
/// The fourth x86 input, the region class (bit 13), is priced and **not** shipped. Alone it
/// is worth -0.121 % pooled on the seven slices, which is above the bar; on top of the other
/// three it is worth **-0.004 %** (93 B in 1,881,371) and it is *larger* on both `.rdata`
/// slices, so it would pay a counter read per bit to duplicate what the three already say.
/// The bit stays probe-only so a later round can price it against a different lane without a
/// rebuild, which is what the spare bits of this word are for.
const LINE_COL_MM_WIDE_LONG_X86_EXP4: u16 =
    LINE_COL_MM_WIDE_LONG_AGREE_EXP4 | X86_ROLE | X86_CALLCOL | X86_ALIGN;
/// Method 82's lane over the columnar body of a dated table (method 95).
///
/// The two transforms this tree already had each solve half of a CSV and neither meets the
/// other. Method 71 transposes a table's columns so the line model reads a column at a time,
/// but the dates in that column are still twenty decimal digits each. Method 87 replaces the
/// dates with nine-digit deltas, but it does it **in place**, so every row stays where
/// it was and the delta is the head of a line rather than a column. [`crate::rectab`] is the
/// composition: the columns transposed *and* the date column written as deltas, so the series
/// is contiguous and the fields that carry it are nine digits wide.
///
/// Measured on the 2 MiB middle slice of an earlier benchmark, one block, `ultra`'s table
/// size (2^27), the three forms coded by the best lane each:
///
/// | form | lane | payload |
/// |---|---:|---:|
/// | untouched | 87 (the shipped lane) | **212,692** |
/// | transposed, dates verbatim | 78 | 213,359 |
/// | transposed, dates as deltas | 82 | **210,090** |
///
/// So the transpose alone is *worse* than what ships (that is what method 71 measures on this
/// corpus), the date delta alone is what ships, and only the pair is smaller than both:
/// -2,602 B (-1.22 %) against the block's shipped payload. On the whole 5,036,036 B `csv`
/// block - one block at the geometry `ultra` keeps - the same comparison is 508,298 B
/// shipped against **503,422 B**, -4,876 B (-0.96 %), and the lane is 82's rather than 78's
/// there too. `the measurement log` §128 has the series.
///
/// The lane is method 82's exactly: same model, same three switch words, same absence of the
/// match-model bits. On the transformed body 82 and its three nearest siblings are within
/// 214 B of each other over 5 MB (82 503,422, 84 503,423, 83 503,429, 92 503,611), so the
/// choice is not delicate, and taking the *simplest* of the leaders is what makes the payload
/// cheap to describe.
///
/// Cost: one 5 MB pass per block that the trial admits, no table of its own beyond 82's, and
/// the body itself - one block's worth of bytes, held for the length of the pass.
pub const METHOD_CM_COL_TS: u8 = 95;

/// The widest counter table any payload of a *shipped* id may declare, in bits: 2^27
/// slots, which is what `ultra` has used since an earlier sweep.
///
/// It is a ceiling and not a size: every CM payload carries its own table size in the
/// `uvar mem` the encoder writes from `decoder_mem_bytes`, and the decoder recovers it
/// with `mem_bits_from_declared`, clamped to this. A crafted header cannot make a reader
/// allocate more than 2^27 slots x the model's slot width for a block.
const MEM_BITS_SHIPPED_MAX: u32 = 27;

/// The widest counter table a payload may declare *at all*: 2^28 slots, which only
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28`] may name.
///
/// Why this is a method byte and not a raised constant: the declared figure is inside the
/// payload, so a 2^28 pair lane declares ~1.09 GiB of decoder memory, which a 1.10 reader
/// - whose `mem_bits_from_declared` stops at 2^27 - reads back as 2^27, builds a counter
/// table half the size, and decodes into rubbish that fails the block digest as
/// "compressed stream truncated". A build that does not know the *id* refuses the block by
/// name instead, which is the difference between a format change and a constant change.
const MEM_BITS_MAX: u32 = 28;

/// The largest counter table a payload of `method` may declare.
///
/// The two ids whose entire purpose is the wider table are 98 and 99; every other id
/// keeps the 2^27 ceiling it was shipped with, byte for byte, so no archive written
/// yesterday changes what it decodes to.
fn mem_ceiling_for_method(method: u8) -> u32 {
    if matches!(
        method,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
    ) {
        MEM_BITS_MAX
    } else {
        MEM_BITS_SHIPPED_MAX
    }
}

/// Method 92's lane with the counter table at **2^28 slots** instead of 2^27 (id 98).
///
/// This is the largest ratio lever this project has left on the table, and the one a
/// *constant* change could not ship. The counter table is 2^27 slots of four bytes on
/// every pair lane and the long-context family reads it twenty-two times a bit; one more
/// bit of it is worth **0.19-0.33 %** on a 1 MiB block (a measurement probe, the three
/// long-context lanes, three corpora) and **-0.315 %** on the whole `canterbury` corpus
/// with every lane raised (`the measurement log` §139.1b).
///
/// What does *not* work is raising the constant: `mem_bits_from_declared` stops at 2^27,
/// so a 1.10 reader handed a payload that declares 2^28's 1,090,584,576 B rebuilds a 2^27
/// table and decodes to the wrong bytes - measured, not predicted: `catzip test` on such an
/// archive returns rc=2 "compressed stream truncated" from every earlier build while the
/// raised build returns "ok, 13 entries". An id the reader does not implement is refused
/// by name instead, which is what makes this the same trade as every other method byte in
/// this table rather than a format break (`the measurement log` §139.4 has both runs).
///
/// The lane is 92's exactly - V29, the long-context word, the agreement stage - and the
/// only thing the id adds is the ceiling on the figure the payload declares. The table
/// size itself still travels in the payload, as it does for every CM id, so a payload that
/// declares 2^27 decodes at 2^27 and the id is not a second spelling of "28".
///
/// Cost: one more full CM pass per admitted block, at 1,156 MiB of charge against a pair
/// lane's 644 - which is what `codec::plan_pool` prices, and what makes the pool hold six
/// concurrent passes instead of seven. `the measurement log` §139.3 has the peak working set
/// (unchanged), the pack wall cost and the reader's 1.29 GiB.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28: u8 = 98;

/// The fourth switch word method 98 is: 92's, unchanged.
///
/// The wide table is not a model switch - it is the size of the table the existing
/// switches already read - so the word, the third word, `exp` and `exp2` are all 92's.
const LINE_COL_MM_WIDE_LONG_TABLE28_EXP4: u16 = LINE_COL_MM_WIDE_LONG_AGREE_EXP4;

/// Method 97's lane with the counter table at **2^28 slots** (id 99).
///
/// 97 and 98 landed together and are orthogonal: 97 is 92's lane plus the causal x86-64
/// role context (a *model* switch), 98 is 92's lane at 2^28 (a *table* size). Neither can
/// name the other's feature - 97's ceiling is 2^27 and 98's word has no x86 bit - so the
/// cell that combines them needs an id of its own, exactly as 97's and 98's reasons for
/// being separate ids predict.
///
/// Priced in the probe before it was built, which is the order this round's brief asked
/// for and the reason the pool exists. Seven 1 MiB `BCJ3`-filtered middle slices of
/// `binaries`' `cargo.exe`, pooled, 97's switch words at both table sizes
/// (a measurement probe, an earlier benchmark, control +0 B at both sizes):
///
/// | | 2^27 | 2^28 | delta |
/// |---|---:|---:|---:|
/// | 97's lane | 1,880,252 | **1,871,161** | **-9,091 B (-0.4835 %)** |
/// | 92's lane (98) | 1,934,112 | 1,924,828 | -9,284 B (-0.4800 %) |
///
/// The table pays the same on the sibling lane, so that is the table and not an
/// interaction with the sweep, and -0.4835 % is ten times the -0.05 % bar the brief set
/// for refusing on the second gigabyte. CPU seconds rise **+6.5 %** per pass (the control
/// band at 2^28 on this box was 0.982-0.999), which the container multiplies by one more
/// candidate pass per block, and the declared figure doubles to what 98 already carries.
///
/// Cost, and it is the whole objection: a 99 block declares **1,090,584,576 B** - the same
/// figure 98 declares, to the byte, because the lane is a pair lane with the same 8 MiB
/// `t_long` inside a 1 GiB counter table - and the reader prices **1,099,842,304 B** for
/// it, 524,288 more than 98's 1,099,318,016, which is the mixer's weight vector grown by
/// the window's four inputs on 32,768 contexts (`model_bytes`) and not a table. Two ids may now declare 2^28,
/// so `codec::wave_cost` charges a wave **two** wide lanes rather than one: a batch of
/// `allow` passes can hold both, and pricing it at one would under-state the plan by
/// 512 MiB.
///
/// The three x86 bits are 97's exactly, the table is 98's exactly, and nothing else
/// differs - which is what makes the id one difference from a sibling and not two.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28: u8 = 99;

/// The fourth switch word method 99 is: 97's, unchanged.
///
/// The wide table is not a model switch, exactly as for 98, so this id's two switch words
/// are 97's and the only thing the byte adds is the ceiling on the declared figure.
const LINE_COL_MM_WIDE_LONG_X86_TABLE28_EXP4: u16 = LINE_COL_MM_WIDE_LONG_X86_EXP4;

/// Method 98's lane with the per-context learning-rate schedule, at 2^28 slots (method
/// 100).
///
/// The cell neither of its two parents could name. [`METHOD_CM_LINE_COL_MM_WIDE_LR`] (88)
/// carries the schedule but its ceiling is 2^27, so it cannot declare the table
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28`] (98) declares; 98 carries the table but not
/// the schedule. `silesia` is the block that wants both: it is the densest text block in
/// the set (72.6 % lowercase, 17.0 % space, 0.023 % digits) and its winner before 98 was
/// 88, i.e. the schedule was already the best thing a 2^27 table could do there.
///
/// The schedule is *not* a new mechanism. It is [`LR_CTX_SCHED`], the same three knees
/// method 88 ships, applied by the same [`apply_lr_ctx_sched`] from the same `exp` bit 14.
/// Nothing new travels in the payload and no switch bit is spent: the model, both rate
/// words, the two match-model bits and the long-context word are 98's exactly, and the
/// only thing this id adds is the pair (schedule, ceiling) that no existing id can spell.
///
/// the earlier notes is the corpus study that pointed here, and
/// `the measurement log` §148 is the measurement: on `silesia`'s own 8 MiB block the schedule
/// is worth **-6,050 B** on 92's lane at 2^27, seven times the three-corpus bar, while
/// every *context* addition the switch space has left is worth zero or less on this block.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28: u8 = 100;

/// The fourth switch word method 100 is: 98's, unchanged.
///
/// The schedule lives in `exp` ([`LR_CTX`]) and the table is not a model switch, so this
/// id's long-context word is 98's exactly.
const LINE_COL_MM_WIDE_LONG_LR_TABLE28_EXP4: u16 = LINE_COL_MM_WIDE_LONG_TABLE28_EXP4;

/// Method 97's lane with the **second-order instruction context** (id 101).
///
/// 97 reads one instruction at a time - what field this byte is in, how far into it, which
/// opcode opened it, and the byte in front of it - and it costs `binaries` 101,533 B
/// (`the measurement log` section 141). Everything it reads is a property of the instruction
/// the byte belongs to. The instruction *before* it is the next rung, and `exp4` had
/// exactly one bit left, so one context of it ships.
///
/// The one that ships is the **operand size the prefixes imply**: `REX.W` and the `0x66`
/// operand-size prefix, crossed with the field. They are the two bytes that decide whether
/// the field about to arrive is one byte, four or eight, and nothing on the lane can see
/// them - `prefixes()` is a *count* of prefixes, not their identity, and orders 1-6 see the
/// prefix bytes without knowing what they mean. Priced on the seven `BCJ3`-filtered 1 MiB
/// slices of `binaries``cargo.exe` at 2^27, one context at a time, on top of 97's own lane
/// (`the measurement log` section 151):
///
/// | second-order context | pooled vs 97 | % |
/// |---|---:|---:|
/// | **operand size (`REX.W`, `0x66`)** | **-38,324 B** | **-2.038 %** |
/// | the opcode bigram | -31,185 B | -1.658 % |
/// | the field shape (address or immediate) | -23,360 B | -1.242 % |
/// | the branch-target cache | -973 B | -0.052 % (refused) |
/// | operand size + bigram | -33,460 B | -1.779 % |
/// | operand size + field shape | -26,996 B | -1.436 % |
/// | all three | -16,392 B | -0.872 % |
///
/// Twenty times the -0.1 % bar this round set for spending a full CM pass per block per
/// geometry, and the combinations are all *worse* than their better half - a joint hash
/// spreads the same evidence over the same table. Smaller on five of the seven slices and
/// +36 / -33 B on the two `.rdata` ones, which is the ladder's problem and not this id's:
/// `ultra` compares payloads by length, so a block where this lane loses keeps the payload
/// 97 wrote.
///
/// It allocates **no table**: the slot reads the counter table every pair lane already
/// holds, so `decoder_mem_bytes` is 97's figure to the byte and the reader prices
/// `X86_SECOND_WINDOW` more inputs - 32,768 x 1 x 4 B = 131,072 B - through `model_bytes`,
/// which is the same term 99's window is priced with and not a table either.
///
/// The other three candidates are priced and **not** shipped: the branch-target cache is
/// under the bar by half (and is the only one that would need a table), and a second
/// second-order context needs a bit the word does not have (`the measurement log` section
/// 150.5).
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE: u8 = 101;

/// The fourth switch word method 101 is: 97's, plus the one bit the word had left.
const LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4: u16 = LINE_COL_MM_WIDE_LONG_X86_EXP4 | X86_SECOND;

/// The columnar form of a dated table (method 95). Declines - returns a stored payload -
/// when the block is not a comma table with a monotone date column.
pub fn encode_column_ts_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    let Some((body, l)) = crate::rectab::encode(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_EXP2;
    let p = &p.clamped();
    let mut out = Vec::with_capacity(body.len() / 3 + 32);
    out.push(METHOD_CM_COL_TS);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // The body is shorter than the block - every dated row loses eleven bytes - so its
    // length cannot be derived from the block's, exactly as 71's and 87's cannot.
    crate::varint::write_varint(&mut out, body.len() as u64);
    crate::varint::write_varint(&mut out, l.ts_col as u64);
    crate::varint::write_varint(&mut out, l.first);
    let body_start = out.len();
    encode_stream(&body, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// A JSON block whose member names were replaced by one-byte ids (method 96).
///
/// The names of a JSON Lines block are the one part a model can *know*: fifteen of them,
/// 1,524,600 B of the 4,306,179 B `json` corpus, each occurring exactly 12,600 times in a
/// fixed order. Deleting them entirely codes to 90,810 B on a 1 MiB slice against the raw
/// block's 90,910 - the match model has already given the text away, which is why this is not
/// a dictionary with a smaller alphabet. Replacing each name with *one byte, distinct per
/// name* codes to **90,316 B, -594 (-0.653 %)** at 2^27 on the same slice, on every one of the
/// ten lanes measured (-594 at 94, -970 at 78): what is worth the bytes is the one-byte
/// *identity*, a context that says which field's value is coming, and it is worth four times
/// what the same bytes without their identity are worth (90,749 with one shared id byte). The
/// two shapes that separate the ids or the values from the block lose - +55 B and +5,860 B -
/// because the ranges the model exploits are line ranges (`crate::jsonkeys` has the table).
///
/// So the body is the block itself with each name replaced in place, the table carried once at
/// the front of the *coded* stream, and the lane is method 94's - the lane `json` ships today.
/// `jsonkeys::worth_it` is one allocation-free pass over the first 8 KiB that answers yes only
/// when the block starts with an object or array and holds eight name occurrences and four
/// distinct names, so a block that is not JSON declines there and pays that pass and nothing
/// more. Compared by size, so a block where 94 still wins keeps 94's payload byte for byte.
///
/// Cost: one more pair lane per block the gate admits, sharing 94's table (so no new table),
/// plus the transform's own two passes over the block. `the measurement log` §133.
pub const METHOD_CM_JSON_KEYS: u8 = 96;

/// Method 92's lane - the long contexts, the finer `t_long` slot *and* the agreement stage -
/// plus a **causal x86-64 instruction sweep** as one more context (method 97): the bytes
/// decide for themselves which field of which instruction they are, and that role is crossed
/// with the opcode, the field's column and the previous byte.
///
/// `binaries` is 15,174,110 B of x86-64 executables - after filter 10 has rewritten the
/// call and `0F`-class operands into absolute targets, one `ultra` block of 15.17 MB - and
/// it is the corpus where every context on this lane is blind in the same way: orders 1-6
/// see "the last six bytes", the sparse and word contexts see shapes of bytes, and the
/// match model sees a repeat. None of them can tell a `mov`'s `disp32` from a `push`'s
/// `imm32`, and those two are the same bytes. [`crate::x86ctx`] is a linear sweep over
/// bytes the decoder already has: it costs nothing on data that is not code, because a
/// sweep over `.rdata` produces roles that are stable and uninformative and the mixer gives
/// the input no weight.
///
/// Measured on seven 1 MiB middle slices of `cargo.exe` at 2^27 counter tables, each slice
/// put through filter 10 first (so the bytes are the ones the CM lane codes), pooled
/// against method 94's lane coded by the probe channel, `exp4` 0x9d against 0x589d:
///
/// | | base | 97's lane | delta |
/// |---|---:|---:|---:|
/// | five `.text`-heavy slices | 1,339,547 | 1,280,469 | **-4.412 %** |
/// | two `.rdata` slices | 595,911 | 596,214 | +0.051 % |
/// | **pooled, seven** | **1,935,458** | **1,882,291** | **-2.852 %** |
///
/// and its three parts on their own, same slices: the instruction role **-2.034 %**, the
/// call-operand column **-0.133 %**, the previous-instruction column **-1.364 %**. The
/// agreement stage **stacks** with the window rather than competing with it: `94 + x86` is
/// -2.795 % and 92's word with the same three bits is **-2.852 %** (-5.037 % on the
/// densest `.text` slice), 1,119 B better and smaller on six of the seven. The two `.rdata`
/// slices are where the sweep has no structure to find, and there the lane is 273 B larger
/// over 596 kB - which the ladder absorbs, because it keeps the smaller payload.
///
/// The container is the only measurement that ships: a block where 97 is not smaller keeps
/// the payload it already had, so no corpus can grow. `the measurement log` §139 has the
/// series.
///
/// Cost: one pair-lane pass per block the line-column trial admits, and no table of its
/// own - the three x86 slots read the model's own counter table - and the agreement stage is
/// 92's 50,688-byte APM, inside the 4 MiB `MIXER_BYTES_MAX` ceiling, so `declared_memory` is
/// still 91/92/94's figure. New since method 94: `exp4` bits 11-14 are one window of four
/// fixed slots, of which this id sets 11, 12 and 14; bit 13 (the region class) is probe-only
/// and set by no shipped byte.
pub const METHOD_CM_LINE_COL_MM_WIDE_LONG_X86: u8 = 97;

/// The JSON name-id lane (method 96): 94's model over a body whose member names are one-byte
/// ids. Declines - returns a stored payload - when the block is not JSON this transform can
/// state, and `crate::jsonkeys::encode` declines on anything whose inverse is not the block.
pub fn encode_json_keys_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    if !crate::jsonkeys::worth_it(data) {
        return stored(data);
    }
    let Some(body) = crate::jsonkeys::encode(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_FINE_EXP4;
    let p = &p.clamped();
    let mut out = Vec::with_capacity(body.len() / 3 + 32);
    out.push(METHOD_CM_JSON_KEYS);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // The body is shorter than the block - every name loses at least one byte - so its length
    // cannot be derived from the block's, exactly as 71's, 87's and 95's cannot.
    crate::varint::write_varint(&mut out, body.len() as u64);
    let body_start = out.len();
    encode_stream(&body, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// Method 83's lane with three more switches, all of them found by the round-15
/// combination search: a [`MATCH_BUCKET`]-way bucket on the match table, the second mixer
/// layer (`exp2` bit 0), the sparse pair (bit 5) and the 16-bit indirect history (bit 8).
///
/// Every one of those bits had been *built* and none had a byte, and every one had only
/// ever been priced alone. Measured on 1 MiB middle slices at 2^27, whole slice as one
/// block, coded body against 83 and against 80 -
///
/// | slice | 83 | **89** | delta |
/// |---|---:|---:|---:|
/// | `binaries` | 304,022 | **299,522** | **-1.48 %** |
/// | `smallfiles` | 51,526 | **51,092** | **-0.84 %** |
/// | `json` | 91,564 | **91,190** | -0.41 % |
/// | `logs` | 66,046 | **65,502** | -0.82 % |
/// | `media` | 1,011,986 | **1,010,323** | -0.16 % |
/// | `csv` | 109,395 | **109,130** | -0.24 % |
/// | `canterbury` | 142,086 | 142,400 | +0.22 % |
/// | `tree` | 143,242 | 143,645 | +0.28 % |
/// | `silesia` | 243,210 | 244,287 | +0.44 % |
///
/// Seven of the fourteen slices are smaller and seven larger, which is exactly the shape a
/// *candidate* has and a replacement does not: the ladder compares payloads by size and
/// keeps the smaller, so the blocks 83 wins keep 83 byte for byte. The lane is offered
/// under the same trial gate as 83 (it is 83 plus three bits, and two of the three - the
/// column contexts and the sparse pair - are line-shaped), and it runs at 86's geometry:
/// the 2^20 match tables, because the 2^24 pair moves the payload by 0.004 % on these
/// slices and costs 8 MiB per candidate.
pub const METHOD_CM_LINE_COL_LAYER_BUCKET: u8 = 89;

/// The switches method 89 implies: 82's five bits, the second mixer layer (`exp2` bit 0),
/// the sparse pair (bit 5) and the 16-bit indirect history (bit 8).
const LINE_COL_LAYER_EXP2: u16 = LINE_COL_EXP2 | 0x01 | 0x20 | 0x100;

/// V23 line lane plus the second mixer layer (method 68).
/// The line lane over a column-transposed table (method 71). Declines - returns a stored
/// payload - when the block is not a fixed-schema table.
pub fn encode_column_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    if data.len() < 32 {
        return stored(data);
    }
    let Some(f) = crate::filters::column_encode(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V23, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    let mut out = Vec::with_capacity(f.len() / 3 + 32);
    out.push(METHOD_CM_COLUMN);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    // The transposed stream is two bytes longer than the block (the column count and a
    // row count); the decoder has to know how many bytes to pull out of the coder.
    crate::varint::write_varint(&mut out, f.len() as u64);
    encode_stream(&f, &p, &mut out);
    out
}

/// V25 line lane plus the indirect model (method 70).
pub fn encode_line_ind_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V23, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    encode_body(data, &p, METHOD_CM_LINE_IND)
}

/// The line lane on **merged pair counters** plus the indirect model (method 78).
///
/// Every context and both switches are method 70's; the one difference is the counter
/// scheme, which is [`Model::V29`] instead of [`Model::V23`]. The pair slot is the one
/// V20/V24 win their blocks with, and it had never been offered to the line contexts -
/// 70, 73 and 75 all carry V23's two-byte probability table. On 1 MiB middle slices at
/// 2^27 the swap is the largest single move the ladder had left:
///
/// | slice | m70 (plain) | m78 (pair) | delta |
/// |---|---:|---:|---:|
/// | `canterbury` | 149,736 | **145,365** | **-2.92 %** |
/// | `tree` | 155,978 | **149,727** | **-4.01 %** |
/// | `enwik8` | 253,127 | **247,531** | **-2.21 %** |
/// | `silesia` | 247,357 | **245,114** | -0.91 % |
/// | `json` | 92,054 | **91,838** | -0.23 % |
/// | `csv` | 109,814 | 109,673 | -0.13 % |
///
/// Against the best *shipped* lane on the same slices it still wins four of six
/// (`canterbury` 149,184 -> 145,365, `enwik8` 248,523 -> 247,531, `tree` 150,956 ->
/// 149,727, `silesia` 247,121 -> 245,114), which is why it is a candidate at `ultra` and
/// not a replacement for anything.
pub fn encode_line_pair_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    encode_body(data, &p, METHOD_CM_LINE_PAIR)
}

/// The line-pair lane over a block whose per-line timestamps were replaced by their
/// deltas (method 79).
///
/// The model is method 78's - same contexts, same counters, same switches - over the
/// bytes [`crate::logts::encode`] produces instead of the block. Everything the lane
/// knows about a line still holds: what is gone is the 24-byte timestamp text, which is
/// 12 bytes more per line than the fixed-width delta that carries the same information,
/// and whose digits are a series rather than symbols.
///
/// Why a method byte and not a filter: §5.2 is explicit that a delta predictor is a
/// model of the stream, not a reversible byte transform, because it needs the first
/// absolute value as state and an inverse that walks line by line. The payload is
/// `[79][uvar mem][uvar delta_len][uvar first_ms][stream]`, where `delta_len` is the
/// length of the transformed body (the block's own length is in the index, and the
/// transform is a contraction whose size the reader cannot derive) and `first_ms` is
/// the block's first timestamp in milliseconds from `1970-01-01T00:00:00.000Z`.
///
/// Measured at `ultra`, an earlier benchmark (5,083,864 B, 51,200 lines, one
/// block): method 78 codes the raw block to 306,801 B and this id codes it to
/// **298,813 B (-7,988, -2.60 %)** - the transformed stream, its own header and all. As
/// archive bytes the corpus goes 307,096 -> **299,108 B** against `zpaq -m5`'s 297,542,
/// i.e. +3.21 % -> **+0.53 %**, 84 % of the gap. A block whose lines are not all
/// stamped declines here (`logts::encode` returns `None` and this returns a stored
/// payload), so no other corpus reaches the model through it.
pub const METHOD_CM_LINE_TS: u8 = 79;

/// The line lane on pair counters, over the block's per-line timestamp deltas (method
/// 79). Declines - returns a stored payload - when the block is not a stamped log.
pub fn encode_line_ts_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    let Some((stream, first_ms)) = crate::logts::encode(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    let p = &p.clamped();
    let mut out = Vec::with_capacity(stream.len() / 3 + 32);
    out.push(METHOD_CM_LINE_TS);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // The transformed body is shorter than the block and the reader cannot derive it
    // from the block's length, exactly as method 71's transposed body cannot.
    crate::varint::write_varint(&mut out, stream.len() as u64);
    crate::varint::write_varint(&mut out, first_ms);
    let body_start = out.len();
    encode_stream(&stream, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// Method 79's lane over the **delta lane** rather than the delta field (method 90).
///
/// The model, the switches and the table size are method 79's, byte for byte; the only
/// difference is the bytes it codes. [`crate::logts::encode_lanes`] replaces each 24-byte
/// timestamp with a digit plane of its own instead of twelve digits at the head of the
/// line, and sizes the field to the block's widest delta rather than to the format's
/// twelve digits:
///
/// * 79 spends **twelve bytes** of every line on a value whose magnitude is bounded by the
///   widest *legal* gap (31.7 years) and not by the data, and it spends them inline, where
///   the digits of two consecutive deltas are a whole line apart and no context of the
///   model can see both at once. On `logs` that is 298,803 B of payload for a series whose
///   first-order deltas carry 9.803 bits a line. Of the difference, **10.21 bits/line is the
///   delta's own information** (measured against the same stream with every digit replaced
///   by `0`: 298,803 against 233,456) and **1,409 B is bearing twelve digits at the head of
///   every line at all** (233,456 against 232,047 for the block with no timestamps in it).
///   An earlier sweep priced the field at 15.220 bits/line from a stream that kept the timestamps
///   and replaced every other byte with a space, which prices the model's *calibration* and
///   not the field: the same twelve-digit fields cost 15.11 bits/line there and 10.11 in
///   the payload. `the measurement log` §122.1 has the five-row table.
/// * 90 puts the rest of every line - the body lane - first, so the line model sees the
///   same one-line-after-another stream it would see without a timestamp at all, and then
///   appends the deltas as `width` digit planes, so two neighbouring bytes of a plane are
///   two neighbouring lines' same-significance digit. That measures **295,325 B** on the
///   same bytes at the same model: 9.887 bits/line, 538 B above the series' own entropy
///   and 3,478 B under 79's payload.
///
/// Why a *new* id and not a change to 79: 79's stream is shipped, so its bytes are a
/// contract. A reader that predates 90 refuses the block ("unknown cm method byte") rather
/// than decoding it into different bytes, which is the additive axis in the format definition §5.1.3.
/// Offered as a candidate beside 79 and compared by size, so a block where 79 wins keeps
/// 79's payload and nothing can grow.
pub const METHOD_CM_LINE_TS_LANE: u8 = 90;

/// Method 79's lane over the block's delta lane (method 90). Declines - returns a stored
/// payload - when the block is not a stamped log, and when the coded body would not be
/// smaller than the block itself.
pub fn encode_line_ts_lane_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    let Some(l) = crate::logts::encode_lanes(data) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    let p = &p.clamped();
    let mut out = Vec::with_capacity(l.stream.len() / 3 + 32);
    out.push(METHOD_CM_LINE_TS_LANE);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // What the inverse cannot derive from the transformed bytes: how many lines there are
    // (a plane is that many bytes long, and the body lane splits into that many lines), the
    // block's first timestamp, and the width of one delta field.
    crate::varint::write_varint(&mut out, l.lines as u64);
    crate::varint::write_varint(&mut out, l.first_ms);
    crate::varint::write_varint(&mut out, l.width as u64);
    let body_start = out.len();
    encode_stream(&l.stream, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// Method 93: the delta lane (90) with its **body lane replaced by a template model**.
///
/// The two timestamp lanes model the clock and nothing else, and the clock is the larger
/// half of what a log costs: on the quick-tier corpus the delta series owns 9.887 bits a
/// line and the rest of the line still costs 36.3. That rest is a sequence of a small
/// number of *line templates* with variable fields in fixed positions - masking a digit
/// run of two or more, a hex run of four or more and a quoted string leaves 295 distinct
/// templates over 51,200 lines, the top 48 covering 86.9 % of them - and no shipped lane
/// looks at it that way.
///
/// [`crate::ltpl::encode_body`] turns the body lane into a template dictionary, one id per
/// line and one **column per (template, field slot)**, and this payload is
///
/// ```text
/// [93][uvar mem][uvar lines][uvar first_ms][uvar width][uvar g_len][coded g ++ planes]
/// ```
///
/// so the delta planes of method 90 are carried byte for byte and the only new work is the
/// body. Column and not one field stream, because a field's value is mostly a function of
/// which field it is: at `-p max` on the whole corpus the body lane costs 236,444 B as
/// text, 326,110 B as a marker skeleton plus one undifferentiated field stream, and
/// **205,941 B** through this transform, which makes the whole payload **269,431 B against
/// method 90's 299,685 B**. `the measurement log` §128 has the arms, the per-corpus table and
/// the two shapes this is not.
///
/// Why a new id: 90's stream is shipped, so its bytes are a contract, and this changes what
/// the body is. A reader that predates 93 refuses the block ("unknown cm method byte")
/// rather than decoding it into different bytes - the additive axis of the format definition §5.1.3.
/// Offered beside 79 and 90 on the same gate and compared by size, so a block where either
/// still wins keeps that payload byte for byte.
pub const METHOD_CM_LINE_TS_TPL: u8 = 93;

/// Method 90's lane over the template model of its body lane (method 93).
///
/// Declines - returns a stored payload - when the block is not a stamped log, when its body
/// lane is not a templated one, and when the coded stream would not be smaller than the
/// block itself.
pub fn encode_line_ts_tpl_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let stored = |d: &[u8]| {
        let mut out = Vec::with_capacity(d.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(d);
        out
    };
    let Some(l) = crate::logts::encode_lanes(data) else {
        return stored(data);
    };
    // The body lane is the block with one timestamp per line removed, and the planes are
    // that many digits per line; `encode_lanes` puts them in that order.
    let Some(planes_at) = l
        .lines
        .checked_mul(l.width)
        .and_then(|n| l.stream.len().checked_sub(n))
    else {
        return stored(data);
    };
    let (body, planes) = l.stream.split_at(planes_at);
    let Some(g) = crate::ltpl::encode_body(body) else {
        return stored(data);
    };
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    let p = &p.clamped();
    let mut stream = Vec::with_capacity(g.len() + planes.len());
    stream.extend_from_slice(&g);
    stream.extend_from_slice(planes);
    let mut out = Vec::with_capacity(stream.len() / 3 + 40);
    out.push(METHOD_CM_LINE_TS_TPL);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    // What the inverse cannot derive: the line count (a plane is that many bytes long),
    // the block's first timestamp, the width of one delta field, and the length of the
    // template stream - the planes are what is left, so the two halves need a split.
    crate::varint::write_varint(&mut out, l.lines as u64);
    crate::varint::write_varint(&mut out, l.first_ms);
    crate::varint::write_varint(&mut out, l.width as u64);
    crate::varint::write_varint(&mut out, g.len() as u64);
    let body_start = out.len();
    encode_stream(&stream, p, &mut out);
    if out.len() - body_start >= data.len() {
        return stored(data);
    }
    out
}

/// The line lane on merged pair counters with the **continuing** match model
/// ([`METHOD_CM_LINE_PAIR_MM`], method 80).
///
/// Every context, both switch words and the counter scheme are [`METHOD_CM_LINE_PAIR`]'s.
/// The one difference is the match model: a live pointer is carried forward instead of
/// being re-derived from the hash at every byte (see [`MM_CONTINUE`] and
/// `CmModel::new_byte`), so a long repeat keeps one pointer for its whole length and the
/// mixer is told how long it has been right. On full-corpus fixtures at 2^27 counters,
/// against method 78 on the same bytes:
///
/// | corpus | m78 | m80 | delta |
/// |---|---:|---:|---:|
/// | `tree` | 474,755 | **457,003** | **-3.74 %** |
/// | `smallfiles` | 492,482 | **474,000** | **-3.75 %** |
/// | `canterbury` | 373,070 | **369,358** | **-0.99 %** |
/// | `enwik8` | 1,814,869 | **1,797,582** | **-0.95 %** |
/// | `logs` | 306,801 | **306,279** | -0.17 % |
/// | `json` | 368,014 | 368,254 | +0.07 % |
///
/// `json` is the one corpus that pays, which is why this is a *candidate* beside 78 and
/// not a replacement for it: the archive compares the two by size, so a block it does not
/// help keeps the payload it had.
pub fn encode_line_pair_mm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    encode_body(data, &p, METHOD_CM_LINE_PAIR_MM)
}

/// Method 74's lane - V11's nine orders and the line-agnostic contexts on merged pair
/// counters, the sharpened selector, and the learned second mixer layer - with the
/// **continuing** match model ([`METHOD_CM_SECOND_LAYER_BM_MM`]).
///
/// The lane itself is unchanged; only the match model is. On the `binaries` fixture
/// (15.2 MiB of executables, BCJ2-filtered the way the container filters them) at 2^27
/// counters, against the same lane with the shipped model: 4,563,054 -> **4,532,783 B
/// (-0.66 %)**, and it is the smallest payload any lane writes on those bytes - the line
/// pair lane at 2^24 is 4,544,728 and at 2^20 4,556,733.
pub fn encode_second_layer_mm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = LAYER_EXP;
    p.exp2 = LAYER_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.big_match = true;
    encode_body(data, &p, METHOD_CM_SECOND_LAYER_BM_MM)
}

/// Method 80's lane with the 2^24 match tables and a [`MATCH_BUCKET`]-way bucket
/// ([`METHOD_CM_LINE_PAIR_BM_BUCKET`], method 83).
///
/// Every context, counter, switch and selector is method 80's; the two differences are in
/// the match model and both are described there. Measured with a measurement probe on the
/// whole-corpus fixture (the concatenated member stream, so one block) at 2^27 counters,
/// payload bytes, against method 80 on the same bytes:
///
/// | corpus | m80 | m83 | delta |
/// |---|---:|---:|---:|
/// | `enwik8` | 1,797,582 | **1,790,973** | **-0.368 %** |
/// | `silesia` | 1,769,465 | **1,764,369** | **-0.288 %** |
/// | `tree` | 457,003 | **456,356** | **-0.142 %** |
/// | `smallfiles` | 474,000 | **473,334** | **-0.141 %** |
/// | `canterbury` | 369,358 | 369,694 | +0.091 % |
/// | `json` | 368,254 | 368,352 | +0.027 % |
///
/// Two corpora pay, which is why this is a candidate beside 80 and not a replacement: the
/// archive compares them by size, so a block it does not help keeps the payload it had.
pub fn encode_line_pair_mm_bucket_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET;
    p.big_match = true;
    encode_body(data, &p, METHOD_CM_LINE_PAIR_BM_BUCKET)
}

/// [`encode_line_pair_mm_bucket_block`] with 80's 2^20 match tables
/// ([`METHOD_CM_LINE_PAIR_BUCKET`], method 84): the same lane and the same bucket, for the
/// blocks too small for the 2^24 pair the pool plan charges only to blocks of 8 MiB and up.
///
/// Measured the same way, against method 80 on the same bytes:
///
/// | corpus | m80 | m84 | delta |
/// |---|---:|---:|---:|
/// | `logs` | 306,279 | **305,770** | **-0.166 %** |
/// | `tree` | 457,003 | **456,302** | **-0.153 %** |
/// | `smallfiles` | 474,000 | **473,340** | **-0.139 %** |
/// | `enwik8` | 1,797,582 | **1,795,997** | -0.088 % |
/// | `versioned` | 557,127 | 557,276 | +0.027 % |
/// | `csv` | 518,392 | 518,461 | +0.013 % |
/// | `json` | 368,254 | 368,473 | +0.059 % |
/// | `canterbury` | 369,358 | 369,696 | +0.091 % |
pub fn encode_line_pair_mm_bucket_small_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = 0x10;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET;
    encode_body(data, &p, METHOD_CM_LINE_PAIR_BUCKET)
}

/// The line lane on pair counters with the column contexts, the second first-layer
/// mixer, the indirect *word* model and the learned match confidence.
///
/// Every one of those four switches was implemented for a probe sweep, enabled by no
/// shipped method byte, and therefore unreachable from an archive: `exp2` bits 7, 12, 14
/// and 13. The contexts, the counter scheme and the selector are method 78's.
pub fn encode_line_col_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_EXP2;
    encode_body(data, &p, METHOD_CM_LINE_COL)
}

/// Method 82's lane with the continuing match model (method 83), see
/// [`METHOD_CM_LINE_COL_MM`]. The switch words are 82's plus the two match bits, so the
/// two payloads differ only in how the match model finds its match after the first byte.
pub fn encode_line_col_mm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM)
}

/// Method 83's lane plus the two switch bits 82 and 83 leave unset (method 84), see
/// [`METHOD_CM_LINE_COL_MM_WIDE`]. The only difference from
/// [`encode_line_col_mm_block`] is `exp2`; the decoder derives the same word from the
/// id, so a payload and its reader cannot disagree about which bits are on.
pub fn encode_line_col_mm_wide_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE)
}

/// Method 84's lane plus the long-context word (method 91), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG`]. Every switch is 84's except `exp4`, which the
/// decoder derives from the id: `LINE_COL_MM_WIDE_LONG_EXP4`.
pub fn encode_line_col_mm_wide_long_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_EXP4;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG)
}

/// Method 94's lane plus the causal x86-64 role context (method 97), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_X86`]. Every switch is 94's except the one more
/// `exp4` bit that turns the sweep on, which the decoder derives from the id - so a
/// payload and its reader cannot disagree about whether the input is in the window.
pub fn encode_line_col_mm_wide_long_x86_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_X86_EXP4;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_X86)
}

/// Method 97's lane plus the second-order instruction context (method 101), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE`]. Every switch is 97's except the one
/// `exp4` bit the second-order slot sits behind, and the *context in that slot* is the id's
/// own (`method_x86b`), so a payload and its reader cannot disagree about which one it is.
pub fn encode_line_col_mm_wide_long_x86_opsize_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4;
    p.x86b_kind = method_x86b(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE);
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE)
}

/// Method 91's lane with its dedicated table's state made finer (method 94), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE`]. Every switch is 91's except the one more
/// `exp4` bit that selects the four-byte slot, which the decoder derives from the id.
pub fn encode_line_col_mm_wide_long_fine_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_FINE_EXP4;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE)
}

/// Method 91's lane plus the agreement stage (method 92): see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE`]. Every switch is 91's; the fourth word adds
/// [`AGREE_APM`], and the decoder derives it from the id.
pub fn encode_line_col_mm_wide_long_agree_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_AGREE_EXP4;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE)
}

/// Method 92's lane with the counter table at 2^28 slots (method 98), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28`].
///
/// Two things, and only two, differ from [`encode_line_col_mm_wide_long_agree_block`]:
/// the id in the payload and `mem_bits`, which is 2^28 here whatever the caller holds
/// (the caller's `mem` supplies the rates, the match model and the record length as
/// usual). The declared figure then follows from `decoder_mem_bytes`, which is the whole
/// mechanism: a reader that implements the id reconstructs 2^28 from it, and a reader
/// that does not refuses the block by name.
pub fn encode_line_col_mm_wide_long_table28_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_TABLE28_EXP4;
    p.mem_bits = MEM_BITS_MAX;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28)
}

/// Method 97's lane with the counter table at 2^28 slots (method 99), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28`].
///
/// Two things, and only two, differ from [`encode_line_col_mm_wide_long_x86_block`]: the
/// id in the payload and `mem_bits`, which is 2^28 here whatever the caller holds - the
/// caller's `mem` supplies the rates, the match model and the record length as usual.
/// Relative to [`encode_line_col_mm_wide_long_table28_block`] it differs in exactly one
/// thing that is not the id, and that is 97's fourth switch word (the three x86 bits) -
/// this id is the one cell neither 97 nor 98 could name.
pub fn encode_line_col_mm_wide_long_x86_table28_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_X86_TABLE28_EXP4;
    p.mem_bits = MEM_BITS_MAX;
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28)
}

/// Method 98's lane with the per-context learning-rate schedule (method 100), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28`].
///
/// One thing, and only one, differs from [`encode_line_col_mm_wide_long_table28_block`]:
/// the `LR_CTX` bit in `exp`. `mem_bits` is 2^28 here whatever the caller holds, as it is
/// for 98 and 99.
pub fn encode_line_col_mm_wide_long_lr_table28_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = LINE_COL_MM_WIDE_LR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2;
    p.exp4 = LINE_COL_MM_WIDE_LONG_LR_TABLE28_EXP4;
    p.mem_bits = MEM_BITS_MAX;
    apply_lr_ctx_sched(&mut p, true);
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28)
}

/// Method 84's lane with the per-context mixer learning rate (method 88), see
/// [`METHOD_CM_LINE_COL_MM_WIDE_LR`]. One bit of `exp` differs from
/// [`encode_line_col_mm_wide_block`], and the decoder derives it from the id.
pub fn encode_line_col_mm_wide_lr_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = LINE_COL_MM_WIDE_LR_EXP;
    p.exp2 = LINE_COL_MM_WIDE_EXP2;
    p.exp3 = LINE_COL_MM_WIDE_EXP3;
    apply_lr_ctx_sched(&mut p, true);
    encode_body(data, &p, METHOD_CM_LINE_COL_MM_WIDE_LR)
}

/// Method 89: 83's lane plus the bucket, the second mixer layer, the sparse pair and the
/// 16-bit indirect history. See [`METHOD_CM_LINE_COL_LAYER_BUCKET`] for the measurement
/// that promoted it.
pub fn encode_line_col_layer_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V29, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LINE_COL_LAYER_EXP2;
    p.exp3 = MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET;
    encode_body(data, &p, METHOD_CM_LINE_COL_LAYER_BUCKET)
}

pub fn encode_line_layer_block(data: &[u8], mem: &CmParams, big_match: bool) -> Vec<u8> {
    let mut p = adaptive_params(Model::V23, mem);
    p.sharp_apm = true;
    p.exp = SELECTOR_EXP;
    p.exp2 = LAYER_EXP2;
    p.big_match = big_match;
    let method = if big_match {
        METHOD_CM_LINE_LAYER_BM
    } else {
        METHOD_CM_LINE_LAYER
    };
    encode_body(data, &p, method)
}

/// V26 with the indirect model (method 69). The lane the structured corpora want:
/// offered as a candidate beside the state-pair and line lanes and compared by size.
pub fn encode_v27_indirect_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V28, mem);
    p.sharp_apm = true;
    p.exp2 = 0x10;
    encode_body(data, &p, METHOD_CM_V27_INDIRECT)
}

/// The V20 pair lane with the *second mixer layer* (method 66), and the same with the
/// 2^24 match tables (method 67).
///
/// This is the lane `max` and `ultra` put first on dense text, so the second layer is
/// applied where the winning payload is produced rather than only in a candidate that
/// has to beat it. Measured on 2 MiB slices against the plain lane at 2^26: -1.20 %
/// binaries, -1.57 % versioned, -0.56 % csv, -0.32 % json, +0.19 % tree, +0.16 %
/// enwik8, for a few percent of pack time.
pub const METHOD_CM_PAIR_LAYER: u8 = 66;
pub const METHOD_CM_PAIR_LAYER_BM: u8 = 67;

/// V20 pair with the second mixer layer (method 66).
pub fn encode_pair_layer_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V20, mem);
    p.sharp_apm = true;
    p.exp2 = LAYER_EXP2;
    encode_body(data, &p, METHOD_CM_PAIR_LAYER)
}

/// V20 pair with the second mixer layer and 2^24 match tables (method 67).
pub fn encode_pair_layer_bm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V20, mem);
    p.sharp_apm = true;
    p.big_match = true;
    p.exp2 = LAYER_EXP2;
    encode_body(data, &p, METHOD_CM_PAIR_LAYER_BM)
}

/// The V25 state-pair lane with a *second mixer layer* (method 65): the same counters,
/// contexts and SSE stages, and a learned combination of the mixer output and the SSE
/// outputs where the shipped lane averages them with fixed weights.
///
/// Measured on 2 MiB slices at 2^26 against the shipped lane: -0.56 % csv, -1.20 %
/// binaries, -1.57 % versioned, -0.32 % json, +0.19 % tree, +0.16 % enwik8, for a few
/// percent of pack time. The two corpora that come out slightly larger are why the
/// format also keeps the old lane: `max` compares the two payloads by size.
pub const METHOD_CM_SECOND_LAYER: u8 = 65;

/// The same lane with the 2^24 match tables (method 74). `big_match` has to travel in
/// the method byte: it changes the model's tables, and the payload carries only the
/// memory declaration. An earlier sweep bug was exactly that - the encoder was handed
/// `big_match = true` for a block of 8 MiB or more while the method byte (65) told the
/// decoder nothing, so every big block on the layered lane failed its digest check
/// (silesia at `max`: 43,508,738 B that would not extract).
pub const METHOD_CM_SECOND_LAYER_BM: u8 = 74;

/// The switches `METHOD_CM_SECOND_LAYER` implies on both sides: the V25 feature word,
/// and the second layer in the second switch word (`exp2` bit0).
const LAYER_EXP: u16 = V24_EXP | SELECTOR_EXP;
const LAYER_EXP2: u16 = 1;

/// The V25 state-pair lane with the second mixer layer (method 65).
pub fn encode_second_layer_block(data: &[u8], mem: &CmParams, big_match: bool) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    p.exp = LAYER_EXP;
    p.exp2 = LAYER_EXP2;
    p.big_match = big_match;
    let method = if big_match {
        METHOD_CM_SECOND_LAYER_BM
    } else {
        METHOD_CM_SECOND_LAYER
    };
    encode_body(data, &p, method)
}

/// The feature word `METHOD_CM_TUNED_V24_STATE_PAIR` implies on both sides.
const V24_EXP: u16 = 16 | 64 | 256;

/// Encode with model V17 (method 46): the text lane on count-pair counters.
pub fn encode_tuned_v17_state_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V17, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_TUNED_V17_STATE)
}

/// Encode with model V22 (method 52): V7's nine orders on count-pair counters.
/// Encode with model V23: V11's contexts plus two line-aligned ones (method 53).
pub fn encode_line_v23_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    // `sharp_apm` has to travel here, not just in the method byte: the decoder derives it
    // from method 53, and when the encoder did not set it the two sides diverged at the
    // first byte. That is why the model measured "byte-identical to V11" for a year - it
    // could not round-trip, so nobody shipped it.
    let mut p = adaptive_params(Model::V23, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_LINE_V23)
}

pub fn encode_wide_v22_state_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V22, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_WIDE_V22_STATE)
}

/// Encode with model V18 (method 47): the wide binary model on count-pair counters.
pub fn encode_wide_v18_state_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V18, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_WIDE_V18_STATE)
}

/// Encode with model V19 (method 48): the record model on count-pair counters.
pub fn encode_record_v19_state_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut p = adaptive_params(Model::V19, mem);
    p.record = record;
    p.sharp_apm = true;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_RECORD_V19_STATE);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    encode_stream(data, &p, &mut out);
    out
}

/// Encode with model V21, a known record length and the sharpened first SSE stage
/// (method 51): V7's nine orders plus V10's three record contexts.
pub fn encode_record_v21_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut p = adaptive_params(Model::V21, mem);
    p.record = record;
    p.sharp_apm = true;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_DEEP_RECORD_V21);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    encode_stream(data, &p, &mut out);
    out
}

/// Encode with the probe method: `[41][uvar exp][uvar exp2][uvar exp3][uvar
/// mem_bits][stream]`, model V11 (or V6/V23/V26, selected by the switch words)
/// with the switches in [`CmParams::exp`], [`CmParams::exp2`] and
/// [`CmParams::exp3`]. This is a sweep harness, not a shipped lane - nothing in the
/// chooser emits it - and the payload stays self-describing so the probe can decode
/// what it wrote.
///
/// **The channel now reaches `ultra`'s table size.** `mem_bits` is clamped to
/// `16..=27`, so a probe can measure at the geometry `ultra` actually encodes
/// (`codec::cm_mem_bits`, 2^27) instead of stopping at `max`'s 2^26. That was the
/// reason `METHOD_CM_TUNED_V24_STATE_PAIR` had to be promoted to a real method byte:
/// the same configuration could not be read back through the container at 2^27.
/// Two things still differ from a shipped payload and both matter to a caller:
/// `declared_memory` reports `u64::MAX` for method 41, so an archive carrying a
/// probe block decodes one block at a time, and the decoder reads `mem_bits` as a
/// *bit count* here instead of a byte figure. The first two switch words are masked to
/// the 15 bits the decoder accepts - the third is accepted whole, because all sixteen of
/// its bits are assigned - so a probe run cannot write a payload that refuses to read.
///
/// `exp3` is the third word: `exp` and `exp2` are full. `encode_experiment`, the two-word
/// form kept for every existing caller, is exactly `encode_experiment3(.., .., .., .., 0)`.
pub fn encode_experiment(data: &[u8], mem: &CmParams, exp: u16, exp2: u16) -> Vec<u8> {
    encode_experiment3(data, mem, exp, exp2, 0)
}

/// Measurement-only overrides for the probe channel, applied to *both* the encoder and
/// the method-41 decoder of the same process.
///
/// The probe's three switch words are carried in the payload, so a sweep of a model
/// *switch* needs no rebuild and no environment. The knobs below are the ones with no
/// bit left and no method byte of their own: the counter and mixer rates, the sharpened
/// first SSE stage, `big_match` and the counter scheme. Putting them in an environment
/// variable keeps them out of the payload - which is what makes them measurement-only -
/// and is safe because the only caller that writes method 41 is a measurement probe, and
/// that program decodes its own payload in the same process.
///
/// A payload written with any of them set therefore decodes only in the process that
/// wrote it; nothing in an archive carries method 41 (`encode_experiment3` is the only
/// writer and no chooser calls it). Same standing as `CM_ABLATE`/`CM_VARIANT`.
///
/// * `CM_PROBE_RATE` - the fixed counter shift, read only when `adaptive` is off.
/// * `CM_PROBE_ADAPTIVE` - `0` selects the fixed-shift counters instead of the count-based
///   ones, which is the only way to price `rate` on a pair lane at all: the pair slot
///   adapts through `ADAPT_RECIP` whenever `adaptive` is set.
/// * `CM_PROBE_LR` - the mixer learning-rate shift.
/// * `CM_PROBE_SHARP_APM` - `0`/`1`, the sharpened first SSE stage.
/// * `CM_PROBE_BIG_MATCH` - `0`/`1`, the 2^24 match tables.
/// * `CM_PROBE_MATCH_CONF` - the match model's confidence scale.
/// * `CM_PROBE_APM_RATE` - the APM/SSE adaptation shift.
/// * `CM_PROBE_LR_W1`, `CM_PROBE_LR_W2`, `CM_PROBE_LR_COOL` - the three knees of the
///   per-context learning-rate schedule ([`LR_CTX`]), so the shape can be chosen in one
///   build instead of one build per point.
/// * `CM_PROBE_X86B` - which second-order instruction context the [`X86_SECOND`] slot
///   carries ([`X86B_OPCODE_BIGRAM`], [`X86B_OPSIZE`], [`X86B_FIELD`], [`X86B_BTB`]). The
///   word has one bit left and there are four candidates, so without this a sweep of the
///   second-order ladder is a rebuild per candidate; with it, the choice is priced on the
///   same slice in the same process, which is also the control control.
fn probe_overrides(p: &mut CmParams) {
    if let Some(v) = probe_env("CM_PROBE_X86B") {
        p.x86b_kind = (v & 0xff) as u8;
    }
    if let Some(v) = probe_env("CM_PROBE_RATE") {
        p.rate = v.clamp(1, 12);
    }
    if let Some(v) = probe_env("CM_PROBE_ADAPTIVE") {
        p.adaptive = v != 0;
    }
    if let Some(v) = probe_env("CM_PROBE_LR") {
        p.mixer_lr = v.clamp(1, 20);
    }
    if let Some(v) = probe_env("CM_PROBE_SHARP_APM") {
        p.sharp_apm = v != 0;
    }
    if let Some(v) = probe_env("CM_PROBE_BIG_MATCH") {
        p.big_match = v != 0;
    }
    if let Some(v) = probe_env("CM_PROBE_MATCH_CONF") {
        p.match_conf = v.clamp(8, 200) as i32;
    }
    if let Some(v) = probe_env("CM_PROBE_APM_RATE") {
        p.apm_rate = v.clamp(1, 12);
    }
    if let Some(v) = probe_env("CM_PROBE_LR_W1") {
        p.lr_warm1 = v.min(255);
    }
    if let Some(v) = probe_env("CM_PROBE_LR_W2") {
        p.lr_warm2 = v.min(255);
    }
    if let Some(v) = probe_env("CM_PROBE_LR_COOL") {
        p.lr_cool = v.min(255);
    }
    if let Some(v) = probe_env("CM_PROBE_LR_WARM") {
        p.lr_warm_step = v.clamp(1, 3);
    }
    // The JSON member-value window has no bit in any switch word (`JSON_WINDOW` says why), so
    // the probe's environment is the whole of what turns it on. Both arms of the A/B are the
    // same build; the arms differ by this variable.
    if probe_env("CM_PROBE_JSONVAL").unwrap_or(0) != 0 {
        p.json_val = true;
    }
}

/// One `u32` probe override, or `None` when unset or unparseable.
fn probe_env(name: &str) -> Option<u32> {
    std::env::var(name).ok().and_then(|s| s.trim().parse().ok())
}

/// The three-word form of [`encode_experiment`]; see it for the payload layout and
/// the two ways a probe payload is not a shipped one.
///
/// It is exactly `encode_experiment4(.., .., .., .., 0)`, and a zero fourth word is
/// not written at all, so every payload this entry point can produce is
/// byte-identical to the one it produced before the long-context word existed.
pub fn encode_experiment3(data: &[u8], mem: &CmParams, exp: u16, exp2: u16, exp3: u16) -> Vec<u8> {
    encode_experiment4(data, mem, exp, exp2, exp3, 0)
}

/// The four-word form: `[41][uvar exp][uvar exp2][uvar exp3][uvar exp4][uvar
/// mem_bits][stream]`, with the fourth word present only when it is non-zero.
///
/// `exp3` bit 15 is the marker: it was masked off by every earlier writer (the words
/// are masked to `0x7fff`), so a payload that carries it is one this build wrote and
/// a three-word payload keeps decoding exactly as it did. `exp4` is the long-context
/// word - see [`CmParams::exp4`] for the six bits.
pub fn encode_experiment4(
    data: &[u8],
    mem: &CmParams,
    exp: u16,
    exp2: u16,
    exp3: u16,
    exp4: u16,
) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    // Mask each switch channel to the bits `decode_block` accepts, so a probe run
    // cannot write a payload the decoder would reject. The encoder and the decoder
    // agree on the same bits per word; anything above them is a caller mistake, not a
    // format. The third word's bit 15 is the fourth-word marker rather than a switch, so
    // the mask above is `0x7fff` and the marker is OR-ed in after it.
    let exp = exp & 0x7fff;
    let exp2 = exp2 & 0x7fff;
    let exp4 = exp4 & EXP4_ASSIGNED;
    // The marker has to be set on a word the decoder reads before it knows the
    // layout, so it goes in `exp3` - whose bit 15 no earlier payload could carry.
    let exp3 = (exp3 & 0x7fff) | if exp4 != 0 { EXP3_HAS_EXP4 } else { 0 };
    // The probe writes the *bit count* where every other method writes a byte
    // figure, and the decoder rejects anything above 2^27: clamp here so a probe
    // encode can never produce a payload its own decoder refuses.
    let mem_bits = mem.mem_bits.clamp(16, 27);
    // Bit 7 selects the model family so a sweep compares like with like: the text
    // lane's V5 contexts, or the binary lane's V6 (V5 plus the wide sparse pairs).
    // The second switch word carries the V26 depth switch, which is why it is not
    // here: `exp` has no bit left.
    let model = if exp3 & MM_PROBE_V29 != 0 {
        // Probe switch: the *pair-counter* line lane (method 78's model), so a
        // match-model change can be priced on the lane the ladder actually wins with
        // rather than on the plain line model.
        Model::V29
    } else if exp2 & 0x200 != 0 {
        // Probe switch: the line lane, so the indirect model can be measured on top of
        // the lane that actually wins the structured corpora.
        Model::V23
    } else if exp2 & 8 != 0 {
        Model::V26
    } else if exp & 0x80 != 0 {
        Model::V6
    } else {
        Model::V11
    };
    let mut p = adaptive_params(model, mem);
    p.sharp_apm = true;
    p.exp = exp;
    p.exp2 = exp2;
    p.exp3 = exp3 & 0x7fff;
    p.exp4 = exp4;
    p.mem_bits = mem_bits;
    // The per-context rate's *schedule* is not in any switch word - it is a constant of the
    // lane, which is why method 88 needs an id. The probe's `LR_CTX` bit therefore has to
    // imply the same schedule, or a row labelled `exp` bit 14 codes a different lane from
    // 88 and the difference is invisible. `CM_PROBE_LR_W1/W2/COOL` still sweep the knees,
    // because `probe_overrides` runs after this.
    apply_lr_ctx_sched(&mut p, exp & LR_CTX != 0);
    // `MM_PROBE_BIG` (see it) is the one switch word bit that names a `CmParams` field
    // rather than an `exp`/`exp2` switch, because the match-table size is not a model
    // switch: it is what the bucket depth divides.
    if exp3 & MM_PROBE_BIG != 0 {
        p.big_match = true;
    }
    probe_overrides(&mut p);
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_EXPERIMENT);
    crate::varint::write_varint(&mut out, exp as u64);
    crate::varint::write_varint(&mut out, exp2 as u64);
    crate::varint::write_varint(&mut out, exp3 as u64);
    if exp4 != 0 {
        crate::varint::write_varint(&mut out, exp4 as u64);
    }
    crate::varint::write_varint(&mut out, p.mem_bits as u64);
    encode_stream(data, &p, &mut out);
    out
}

/// Measurement-only: the probe channel's payload on an **explicitly given** parameter
/// set, so one process can price a grid over the model's *constants*.
///
/// [`encode_experiment4`] derives its parameters from the switch words - it builds
/// `adaptive_params(model, mem)`, folds the `exp3` rate word in and then runs
/// `probe_overrides` - which is exactly what makes it a probe of the *switches*. The
/// constants a per-block search would carry (the mixer's learning-rate shift, the
/// counter-rate offset, the APM/SSE rate, the initial mixer gain) are not switch bits, so
/// pricing them there would need one rebuild or one environment variable per cell. This
/// entry point takes the [`CmParams`] whole and codes from it verbatim.
///
/// Three things it does *not* take from the caller, because they are lane identity rather
/// than constants, and it applies them the way `encode_experiment4` does so a body measured
/// here is comparable with `cmgrid`'s to the byte: the switch words are masked to what
/// `decode_block` accepts, `LR_CTX` implies [`LR_CTX_SCHED`] ([`apply_lr_ctx_sched`]), and
/// `MM_PROBE_BIG` sets `big_match`.
///
/// The header is the probe's, field for field: `[41][uvar exp][uvar exp2][uvar
/// exp3][uvar exp4][uvar mem_bits][stream]`. It writes no shipped id, nothing in an
/// archive calls it, and one field of `CmParams` it honours is carried by no payload -
/// [`CmParams::mix_gain`] - so a body it codes with a nonzero gain does **not** decode
/// back to its input. Every call that leaves that figure at zero round-trips.
pub fn encode_probe_set(
    data: &[u8],
    p: &CmParams,
    exp: u16,
    exp2: u16,
    exp3: u16,
    exp4: u16,
) -> Vec<u8> {
    let exp = exp & 0x7fff;
    let exp2 = exp2 & 0x7fff;
    let exp4 = exp4 & EXP4_ASSIGNED;
    let exp3 = (exp3 & 0x7fff) | if exp4 != 0 { EXP3_HAS_EXP4 } else { 0 };
    let mut q = *p;
    q.exp = exp;
    q.exp2 = exp2;
    q.exp3 = exp3;
    q.exp4 = exp4;
    // The clamp is the probe decoder's ceiling (27). A measurement that has to price a
    // lane at the width only a *shipped* id may declare - 98/99/100/102's neighbours at
    // 2^28 - lifts it through `CMC_ALLOW28`, which no archive and no decoder reads: the
    // body is still comparable, because the table size is the caller's figure and the
    // payload this writes is the probe's.
    let ceiling = if std::env::var("CMC_ALLOW28")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        28
    } else {
        27
    };
    q.mem_bits = q.mem_bits.clamp(16, ceiling);
    apply_lr_ctx_sched(&mut q, exp & LR_CTX != 0);
    if exp3 & MM_PROBE_BIG != 0 {
        q.big_match = true;
    }
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_EXPERIMENT);
    crate::varint::write_varint(&mut out, exp as u64);
    crate::varint::write_varint(&mut out, exp2 as u64);
    crate::varint::write_varint(&mut out, exp3 as u64);
    if exp4 != 0 {
        crate::varint::write_varint(&mut out, exp4 as u64);
    }
    crate::varint::write_varint(&mut out, q.mem_bits as u64);
    encode_stream(data, &q, &mut out);
    out
}

/// Encode with model V11: V5 contexts, the six-bucket match SSE stage, adaptive
/// counters and the sharpened first SSE stage (method 38).
pub fn encode_tuned_v11_apm_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = adaptive_params(Model::V11, mem);
    p.sharp_apm = true;
    encode_body(data, &p, METHOD_CM_TUNED_V11_APM)
}

/// Encode with model V10, a known record length and the sharpened first SSE stage
/// (method 35).
pub fn encode_record_apm_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    // The decoder refuses a record above `RECORD_MAX`, so an encoder that emitted one
    // would produce a payload nothing can read. Clamp rather than panic: the record
    // length is a knob, and a caller asking for a larger one wants a valid block.
    let record = record.clamp(1, RECORD_MAX);
    // The byte names the rates and the model; only the record length travels.
    let mut p = encoder_params(METHOD_CM_RECORD_V10, mem.mem_bits);
    debug_assert_eq!(p.model, Model::V10);
    p.record = record;
    p.sharp_apm = true;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_RECORD_V10_APM);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    let body_start = out.len();
    encode_stream(data, &p, &mut out);
    if out.len() - body_start >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(crate::lz::METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Encode with model V10: detect the record length, then code with it.
pub fn encode_record_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_record_with(data, mem, detect_record(data, 96 << 10))
}

/// Encode with model V10 and a record length the caller already knows: the block
/// chooser detects it once for the whole block, so a sample cannot pick a
/// different length than the full pass would.
pub fn encode_record_with(data: &[u8], mem: &CmParams, record: usize) -> Vec<u8> {
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut p = adaptive_params(Model::V10, mem);
    p.record = record;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_RECORD_V10);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
    crate::varint::write_varint(&mut out, record as u64);
    let body_start = out.len();
    encode_stream(data, &p, &mut out);
    if out.len() - body_start >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(crate::lz::METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}
/// Model V2 with the wide rates and the blended SSE tail: `[23][uvar mem][stream]`.
///
/// This is the binary counterpart of [`METHOD_CM_TUNED_V4_BLEND`]: `x-ray`
/// 3,898,459 versus 3,902,512 for method 13 (-0.10%).
pub const METHOD_CM_WIDE_V2_BLEND: u8 = 23;
/// Model V4 (V3 plus a second, long match model): `[18][uvar mem][stream]`.
pub const METHOD_CM_V4: u8 = 18;
/// Model V4 with a pre-filter: `[19][filter_id][uvar mem][stream]`.
pub const METHOD_CM_V4_FILTERED: u8 = 19;
/// Model V4 with the text-tuned counters: `[20][uvar mem][stream]`.
pub const METHOD_CM_TUNED_V4: u8 = 20;
/// Model V4 with the wide counters: `[21][uvar mem][stream]`.
pub const METHOD_CM_WIDE_V4: u8 = 21;
/// Model V2 with the counters tuned for structured binary (`rate = 5`,
/// `mixer_lr = 10`), superseding method 12: `[13][uvar mem][stream]`.
///
/// A sweep of both adaptation constants on the two corpora where the default is
/// wrong (`x-ray`, `osdb`) found the joint optimum at `rate = 5`, `mixer_lr = 10`:
///
/// | | `lr` 8 | `lr` 10 | `lr` 12 | `lr` 14 (default) |
/// |---|---|---|---|---|
/// | `x-ray`, rate 3 | 4,269,491 | 4,192,317 | - | - |
/// | `x-ray`, rate 4 | - | 4,092,460 | - | 4,144,827 |
/// | `x-ray`, rate 5 | 3,955,522 | **3,902,512** | 3,907,972 | - |
/// | `x-ray`, rate 6 | - | 3,954,434 | 3,978,385 | - |
/// | `x-ray`, rate 7 | - | 4,019,867 | 4,064,276 | - |
/// | `osdb`, rate 5 | 2,864,899 | **2,808,788** | 2,838,966 | - |
/// | `osdb`, rate 6 | - | 2,898,144 | 2,955,823 | - |
///
/// Method 12 keeps its own (rate 4, lr 10) constants forever so payloads written
/// by the build that emitted it still decode, but the encoder no longer emits it:
/// 13 dominates it on every corpus measured.
pub const METHOD_CM_WIDE_V2: u8 = 13;

/// Largest dictionary the CM lane will prime with (method 7 only).
///
/// Priming costs one model update per dictionary bit, per block, so a dictionary
/// priced against a 4 KiB block is pure loss and the encoder gives up beyond this
/// size.
///
/// The *container* does not go through this guard: it primes with
/// [`encode_dict_pair_block`], which has no size limit and takes whatever tail the
/// caller hands it. a measurement probe measured this method instead, which is why
/// a tail above 4 MiB read as "priming does nothing at all" until an earlier sweep -
/// `encode_dict_block` silently returns the cold payload at that point, and method 7
/// is not what any archive emits.
pub const MAX_DICT: usize = 4 << 20;

/// Byte-context orders mixed by models V1 and V2. Order 5 is deliberately
/// absent: it is the gap model V3 fills.
const ORDERS: [usize; 5] = [1, 2, 3, 4, 6];
/// V3 mixes order 5 as well: six byte orders instead of five.
const ORDERS_V3: [usize; 6] = [1, 2, 3, 4, 5, 6];
/// Orders for V7: the V3 set plus 8, 12 and 16, the depth the zpaq `-m5` model
/// reaches with its sparse set. Zero-count contexts simply return p = 1/2.
const ORDERS_V7: [usize; 9] = [1, 2, 3, 4, 5, 6, 8, 12, 16];

/// Order of the second (stricter) match model: a 12-byte hash finds a longer,
/// more reliable match than the 6-byte one, and the two disagree often enough to
/// be worth separate mixer inputs (the PAQ line pairs a short and a long match
/// model for exactly this reason - Mahoney, "Adaptive Weighting of Context Models
/// for Lossless Data Compression", 2005).
const MATCH2_ORDER: usize = 12;
/// Orders for V26: the V7 set plus 24 and 32.
///
/// The two additions are the long end of the scale the match models cover only when
/// they *hit*: a 24- and a 32-byte byte context still predict from a repeating
/// paragraph or a fixed record layout when the 6-byte matcher has already given up,
/// and they cost one hashed lookup per bit each, no memory (the table is shared).
const ORDERS_V26: [usize; 11] = [1, 2, 3, 4, 5, 6, 8, 12, 16, 24, 32];
/// Largest context set any model uses. The arrays are sized for it and the model
/// decides how many entries are live, so adding a model never changes the
/// arithmetic of the frozen ones.
const MAXORDERS: usize = 11;
/// Word contexts (Milestone B): current word, and current word together with
/// the previous one. Text and source code are structured in words, and a byte
/// context of order 6 cannot see "ation" across a 7-letter word boundary.
/// (Word models in the PAQ line: Mahoney's lpaq/paq8 "word model", 2007.)
const NWORD: usize = 2;
/// inputs = orders + words + order-0 + match + bias + sparse. Live input count
/// per model is `Model::n_inputs`; the mixer and the input array are sized for
/// the largest model and the extra slots stay zero, which is what lets one
/// implementation serve every generation without changing their arithmetic.
///
/// The 28: order-0, match, bias, match2 and the two stride slots (6), `V10`'s three
/// record contexts (3), the four wide sparse pairs `n_extra` (`V6`/`V7`/`V18`/`V19`/
/// `V21`/`V22`) plus the two line contexts, the ten slots the `exp2` probe window can
/// claim, and the six the `exp4` long-context window claims. The largest model is
/// `V21` (nine orders, ten extra inputs) with both windows full: 9 + 2 + 4 + 10 + 10 + 6
/// = 41 = `MAXORDERS + NWORD + 28`. `next_slots` pushes the four shared long-context
/// slots but not the two dedicated ones, so its list is shorter than that.
const MAXINPUTS: usize = MAXORDERS + NWORD + 28;

/// Contexts of the second mixer layer: 7 match buckets x 16 high nibbles x 8 bit
/// positions.
const MIXER2_CTXS: usize = 7 * 16 * 8;

/// Context groups that get their own StateMap in the count-pair mode.
const SM_GROUPS: usize = 32;
const PROB_BITS: u32 = 12;
/// The 11-bit probability of "1" is what every model predicts; the domain is
/// shared with the range coder, and the compression models in `pq` need it too.
pub(crate) const P_MAX: u32 = 1 << PROB_BITS; // 4096

/// Which model set a payload was written with.
///
/// Model changes are decoder behaviour (the tables must evolve identically), so a
/// model change needs its own payload type, exactly like the counter tuning. `V1`
/// is what methods 2/4/7/8 have always meant and stays frozen; `V2` adds the
/// sparse context and the third SSE stage, and travels as methods 9/10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// Orders 1,2,3,4,6 + 2 word contexts + order-0 + match, two APM stages.
    V1,
    /// Adds a sparse (pos-2, pos-3) context input and a third APM stage keyed on
    /// match confidence. Measured at 1 MiB blocks versus V1: `osdb` -1.33%,
    /// `samba` -0.84%, `wiki4m` -0.50%, `dickens` -0.43%.
    V2,
    /// V2 plus order 5, i.e. six byte contexts instead of five (11 mixer inputs
    /// instead of 10). The hashed table is shared, so the extra context costs no
    /// memory, only one more lookup per bit.
    ///
    /// V3 plus a second match model keyed on a 12-byte hash: a long, verified
    /// match predicts the next byte far better than a 6-byte one when it is right,
    /// and the mixer can weigh the two against each other.
    V4,
    /// Same family as the context sets in the PAQ line (Mahoney, "Adaptive
    /// Weighting of Context Models for Lossless Data Compression", 2005, and
    /// lpaq/paq8), where each generation adds one order.
    V3,
    /// V4 plus two sparse contexts aimed at record-structured data: the bytes at
    /// `-8` and `-16` (a fixed record stride) and the bytes at `-1` and `-4`.
    ///
    /// This is the one lever the canterbury analysis points at: `kennedy.xls` is
    /// 44 % zero bytes, has no repeat longer than ~12 bytes and is packed 3.2x
    /// worse than zpaq -m5, so the redundancy is in short contexts the model does
    /// not currently look at. Measuring a record-stride *transpose* showed it
    /// cannot be done with a filter (every stride was 17-53 % worse); the context
    /// has to sit inside the mixer, next to all the others.
    V5,
    /// V5 plus four wider sparse pairs - `(1,3)`, `(1,4)`, `(4,8)` and `(2,4)` -
    /// for the binary path. On `silesia` the extra pairs gain `ooffice` 1.7 %,
    /// `mr` 0.3 % and `x-ray` 0.1 %, and on `kennedy.xls` a further 3.5 %, while
    /// text loses 0.2 % (`alice29.txt` 38,418 -> 38,491) - so they are a separate
    /// model the chooser can pick, not a global change.
    V6,
    /// V6 plus orders 8, 12 and 16 - the context depth of the zpaq `-m5` model.
    V7,
    /// V5 plus a six-bucket match-confidence SSE stage (method 38).
    ///
    /// V5 and every model after it already feed the mixer a match input scaled by
    /// `match_len`, and V2 and later refine the mixed probability through an SSE
    /// stage keyed on three match states (none, short, long). Three buckets cannot
    /// tell a 16-byte match from a 200-byte one, and that is exactly the range where
    /// the match model's reliability changes: `kennedy.xls` has no repeat longer than
    /// 12 bytes, source text has repeats of hundreds. Six buckets cost 768 more
    /// `u16` cells (1.5 KiB) and no extra pass.
    V11,
    /// V10 plus the mixer learning-rate schedule (method 43).
    ///
    /// A fresh mixer starts from weights of `1/n`, which is nowhere near right for
    /// a structured block, and one learning rate cannot serve both the first part
    /// of the block and the rest. Measured on `kennedy.xls`: **-4.5 %** against V6
    /// (44,144 -> 42,157) and -5.1 % on V11, while every other sample costs
    /// 0.03-0.6 % - so it is offered as a candidate for record blocks only.
    V14,
    /// V10 plus the three-phase mixer warm-up (method 45).
    ///
    /// V14 ramps the mixer learning rate by three shifts for the first 64 KiB and
    /// then drops to the shipped rate, which is a step: invisible on a 32 MiB block,
    /// a cliff on a 1 MiB one. This version falls by one shift per doubling of the
    /// block position (32 KiB, 128 KiB, 512 KiB, then the shipped rate) and measured
    /// better exactly where the step helped: `kennedy.xls` 43,068 -> 41,865 against
    /// V14 on V11's contexts, 3,818 -> 3,781 on a 64 KiB slice of it. Text stays
    /// within 0.3 % either way, so it is a candidate for record blocks, like V14.
    V16,
    /// V11 with count-pair counters: one byte per slot holding `(n0 << 4) | n1`,
    /// and one 256-entry StateMap per context group turning that pair into a
    /// probability (method 46).
    ///
    /// This is the ICM of the PAQ line reduced to its essential parts: the slot
    /// remembers *how many* of each bit the context produced, not just a running
    /// probability, and a learned map per context translates that into `P(1)`.
    /// Measured at 1 MiB blocks against V11: `kennedy.xls` **-26.2 %**
    /// (45,379 -> 33,474), `tree` **-2.2 %**, `smallfiles` **-2.2 %**, `enwik8`
    /// -1.2 %, `csv` -0.4 %, `xml` -0.2 %, and `dickens` +0.7 % as the only loss.
    V17,
    /// V6 with count-pair counters (method 47): the wide binary model, same idea.
    V18,
    /// V10 with count-pair counters (method 48): the record model, same idea.
    V19,
    /// V17's contexts, but both counters share one 32-bit slot and a learned
    /// per-group weight blends the StateMap estimate with the plain probability
    /// counter. One random cache line per input, and better on both prose and
    /// records than either counter alone.
    V20,
    /// V7 plus three contexts at the *detected* record length: the byte one record
    /// back, the pair two records back, and the pair (record back, previous byte).
    ///
    /// This is the paq8 "record model" idea, and it is the one structure the fixed
    /// strides of V5/V6 cannot reach: `kennedy.xls` repeats at **13** bytes, not at
    /// 8 or 16 (86.2 % of positions match the byte 13 back), and its conditional
    /// entropy falls from 130 KiB with `-1` to 27.8 KiB with `-13`, 20.1 KiB with
    /// both. The length is detected by the encoder and carried in the payload.
    V10,
    /// V7's nine orders plus V10's three record contexts, on state counters.
    ///
    /// V10's own documentation calls it "V7 plus three record contexts", but its
    /// order set is V5's six - so the combination was never actually measured.
    /// Depth and stride answer different questions (`kennedy.xls` needs the stride,
    /// `dickens` needs depth 16), and a file can have both, so this model asks for
    /// both at once: nine orders, four wide sparse pairs, three record contexts.
    V21,
    /// V18's counter scheme on V7's nine orders: depth and state counters, which
    /// the binary lane had only ever been offered separately.
    V22,
    /// V11's contexts plus two line-aligned ones: the byte at the same column of the
    /// previous line, and the pair starting there. Aimed at record-shaped text whose
    /// records are not a fixed width - log lines, CSV rows, JSONL.
    V23,
    /// V11 with two more byte contexts (orders 24 and 32).
    ///
    /// Everything else is V11 byte for byte, so a measurement against V11 isolates the
    /// two added inputs and nothing else. The hashed table is shared between context
    /// groups, so the extra depth costs no memory - only two more lookups per coded
    /// bit, and the two hash updates per byte that feed them.
    V26,
    /// V26 on **pair counters** (method 69) plus the indirect model: the eleven orders
    /// of V26 over the merged `(state, p12, count)` slot V20 uses.
    ///
    /// This is the lane the round-107 sweep says nothing else reaches. On 4 MiB slices
    /// at 2^24 against V26 on plain counters:
    ///
    /// | slice | V26 | V28 (pair) | V28 + indirect |
    /// |---|---:|---:|---:|
    /// | `tree` | 537,353 | **518,448** | **514,416** |
    /// | `binaries` | 1,478,536 | **1,429,719** | **1,427,686** |
    /// | `enwik8` | 965,821 | **949,982** | 950,244 |
    /// | `csv` | 440,475 | 438,580 | **429,265** |
    /// | `json` | 377,584 | 379,397 | **376,686** |
    ///
    /// so the pair counters are worth -1.6 to -3.5 % and the indirect model adds the
    /// structured-data win on top. Where the two disagree the container compares
    /// payloads, which is why both exist as candidates.
    V28,
    /// V23's contexts and line model, on **merged pair counters** (method 78).
    ///
    /// Byte for byte the contexts of [`Model::V23`] - six orders, two word contexts,
    /// order-0, the two match models, the sparse/strid/line inputs - with one 32-bit
    /// `(state, p12, count)` slot per context instead of the two-byte probability table,
    /// exactly as V20 reads it. The pair slot is what every ladder lane that wins a
    /// block uses (V20, V24, V25) and the line contexts had never been offered it: 70,
    /// 73, 75, 68 and 71 all carry V23's plain counters. Measured on 1 MiB middle
    /// slices at 2^27 against method 70: `canterbury` -2.92 %, `tree` -4.01 %,
    /// `enwik8` -2.21 %, `silesia` -0.91 %, `json` -0.23 %, `csv` -0.13 %.
    ///
    /// `state_counters` is true as well as `pair_counters`, which is what makes this
    /// the *same* configuration the probe channel measured (`exp` bits 4|6): the pair
    /// test is what allocates `t_pair`, and `state_mode` is what `predict`'s pair arm
    /// reads. `slot_bytes` takes the pair branch, so the declared decoder memory prices
    /// the four-byte slot honestly instead of the two bytes the enumerant would imply.
    V29,
}

impl Model {
    /// Byte-context orders this model mixes.
    fn orders(self) -> &'static [usize] {
        match self {
            Model::V1 | Model::V2 => &ORDERS,
            Model::V3
            | Model::V4
            | Model::V5
            | Model::V6
            | Model::V10
            | Model::V11
            | Model::V14
            | Model::V16
            | Model::V17
            | Model::V18
            | Model::V19
            | Model::V20
            | Model::V23
            | Model::V29 => &ORDERS_V3,
            Model::V7 | Model::V21 | Model::V22 => &ORDERS_V7,
            Model::V26 | Model::V28 => &ORDERS_V26,
        }
    }

    /// Live mixer inputs: orders + two word contexts + order-0 + match + bias +
    /// sparse. The input array is `MAXINPUTS` long; entries past this are zero
    /// and carry zero weight, so a smaller model behaves exactly as before.
    fn n_inputs(self) -> usize {
        self.orders().len() + NWORD + 4 + self.extra_inputs()
    }

    /// Inputs a model adds beyond orders + words + order-0 + match + bias + sparse.
    fn extra_inputs(self) -> usize {
        match self {
            Model::V4 => 1,
            Model::V5 | Model::V11 | Model::V17 | Model::V20 | Model::V26 | Model::V28 => 3,
            Model::V23 | Model::V29 => 5,
            Model::V6 | Model::V7 | Model::V18 | Model::V22 => 3 + Model::V6.sparse_pairs(),
            Model::V10 | Model::V14 | Model::V16 | Model::V19 | Model::V21 => {
                3 + Model::V6.sparse_pairs() + 3
            }
            _ => 0,
        }
    }

    /// V4 adds the second (12-byte) match model.
    fn has_match2(self) -> bool {
        matches!(
            self,
            Model::V4
                | Model::V5
                | Model::V6
                | Model::V7
                | Model::V10
                | Model::V11
                | Model::V14
                | Model::V16
                | Model::V17
                | Model::V18
                | Model::V22
                | Model::V19
                | Model::V20
                | Model::V21
                | Model::V23
                | Model::V26
                | Model::V28
                | Model::V29
        )
    }

    /// V5 adds the stride (`-8`, `-16`) and skip (`-1`, `-4`) contexts.
    fn has_stride(self) -> bool {
        matches!(
            self,
            Model::V5
                | Model::V6
                | Model::V7
                | Model::V10
                | Model::V11
                | Model::V14
                | Model::V16
                | Model::V17
                | Model::V18
                | Model::V22
                | Model::V19
                | Model::V20
                | Model::V21
                | Model::V23
                | Model::V26
                | Model::V28
                | Model::V29
        )
    }

    /// V10 adds the record-length contexts.
    fn has_record(self) -> bool {
        matches!(
            self,
            Model::V10 | Model::V14 | Model::V16 | Model::V19 | Model::V21
        )
    }

    /// Wider sparse pairs carried by V6.
    fn sparse_pairs(self) -> usize {
        match self {
            Model::V6 | Model::V7 | Model::V18 | Model::V19 | Model::V21 | Model::V22 => 4,
            _ => 0,
        }
    }

    /// How many match-model hash tables the model allocates: the declared decoder
    /// memory has to account for them, so the count is model-dependent.
    fn match_tables(self) -> u64 {
        if self.has_match2() {
            2
        } else {
            1
        }
    }

    /// V2 and later add the sparse (pos-2, pos-3) context.
    fn has_sparse(self) -> bool {
        matches!(
            self,
            Model::V2
                | Model::V3
                | Model::V4
                | Model::V5
                | Model::V6
                | Model::V7
                | Model::V10
                | Model::V11
                | Model::V14
                | Model::V16
                | Model::V17
                | Model::V18
                | Model::V19
                | Model::V20
                | Model::V23
                | Model::V26
                | Model::V28
                | Model::V29
        )
    }

    /// V2 and later add the match-confidence SSE stage.
    fn has_match_sse(self) -> bool {
        matches!(
            self,
            Model::V2
                | Model::V3
                | Model::V4
                | Model::V5
                | Model::V6
                | Model::V7
                | Model::V10
                | Model::V11
                | Model::V14
                | Model::V16
                | Model::V17
                | Model::V18
                | Model::V22
                | Model::V19
                | Model::V20
                | Model::V21
                | Model::V23
                | Model::V26
                | Model::V28
                | Model::V29
        )
    }

    /// V23 adds the two line-aligned contexts.
    fn has_line(self) -> bool {
        matches!(self, Model::V23 | Model::V29)
    }

    /// V14 starts the mixer learning rate high and settles down after 64 KiB.
    fn warm_lr(self) -> bool {
        matches!(self, Model::V14)
    }

    /// V17-V19 store count pairs and predict through a per-context StateMap.
    fn state_counters(self) -> bool {
        matches!(
            self,
            Model::V17 | Model::V18 | Model::V19 | Model::V21 | Model::V22 | Model::V29
        )
    }

    /// V20 keeps both counters in one 32-bit slot.
    fn pair_counters(self) -> bool {
        matches!(self, Model::V20 | Model::V28 | Model::V29)
    }

    /// Bytes per slot in the counter table.
    fn slot_bytes(self) -> u64 {
        if self.pair_counters() {
            4
        } else if self.state_counters() {
            1
        } else {
            2
        }
    }

    /// V16 instead falls by one shift per doubling of the block position.
    fn warm3(self) -> bool {
        matches!(self, Model::V16)
    }

    /// Index units this model adds to the counter's visit count before the adaptation
    /// step is looked up: negative adapts faster, and only [`Model::V29`] uses it.
    ///
    /// This is a per-model constant rather than a `CmParams` field because it changes what
    /// the decoder must reproduce: folding it into the enumerant means an old payload
    /// keeps the table it was written with by construction. V29 was measured with the
    /// probe channel's rate word before it was promoted - one unit faster is
    /// -0.18 to -0.42 % on `tree`, `canterbury`, `enwik8`, `json` and `csv`, a second is
    /// -0.04 to -0.11 % more, and *slower* loses on every one of them (see
    /// `encode_line_pair_block`).
    fn sm_rate_off(self) -> i32 {
        match self {
            Model::V29 => -2,
            _ => 0,
        }
    }

    /// How many match-state buckets the third SSE stage keys on: the original
    /// three (none, `match_len < 16`, longer) or, for V11, six.
    fn match_sse_buckets(self) -> usize {
        if matches!(self, Model::V11 | Model::V26 | Model::V28) {
            6
        } else {
            3
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CmParams {
    // Declared-memory ceiling, see `encode_body`; `mem_bits` above this would not
    // round-trip because the decoder clamps the reconstructed size.
    /// Count-based adaptive counter rate instead of the fixed `rate` shift.
    ///
    /// Each counter then carries a 12-bit probability and a 4-bit hit count in the
    /// same `u16`, and moves `1/(count+2)` of the way to the target instead of
    /// `1/2^rate` every time - the `StateMap` of the PAQ line (Mahoney, "Adaptive
    /// Weighting of Context Models for Lossless Data Compression", 2005; lpaq1's
    /// `StateMap::update` uses the same `1/(n+1.5)` form). Counts are capped at 15,
    /// so a settled counter ends up at `1/17`, slightly slower than the fixed
    /// `1/16` it replaces, while a fresh one adapts in two steps rather than
    /// sixteen. Per-block model resets are exactly where that matters.
    pub adaptive: bool,
    /// Blend weights of the four probability sources the far end of the model
    /// averages: the mixer output and the three SSE stages. `[1,1,1,1]` is the
    /// shipped equal average (and reduces to the previous `>> 2` exactly), so this
    /// is a sweep knob, not a payload field - changing it needs a method byte.
    pub sse_weights: [u32; 4],
    /// Confidence scale of the match model input, in stretch units per matched
    /// byte (capped at 32 bytes): 56 is the shipped value, swept in the measurement log.
    pub match_conf: i32,
    /// APM/SSE adaptation rate (shift). Frozen at 6: a sweep of 5..8 was flat
    /// (text best at 6, `x-ray` 0.03% better at 7, everything else worse - see
    /// the measurement log), and no method byte carries this value, so a caller that
    /// changed it would produce a payload the decoder reads with 6. Changing it
    /// therefore needs a new method byte, like the counter and mixer rates.
    pub apm_rate: u32,
    /// log2 of the counter-table size.
    pub mem_bits: u32,
    /// Counter adaptation shift (smaller adapts faster).
    pub rate: u32,
    /// Mixer learning-rate shift.
    pub mixer_lr: u32,
    /// Per-context learning-rate schedule ([`LR_CTX`]): the two visit thresholds the
    /// mixer steps `2` and `1` shifts faster than before, and the one past which it
    /// steps `1` shift slower. Three numbers instead of a table because the whole
    /// schedule is monotone in the visit count and a sweep only has to move the two
    /// knees. Measurement-only until a method byte carries the winning shape.
    pub lr_warm1: u32,
    pub lr_warm2: u32,
    pub lr_cool: u32,
    /// The shift the schedule subtracts for the two warm regions: the fast step.
    pub lr_warm_step: u32,
    /// Model set to code with; the encoder picks the method byte to match.
    pub model: Model,
    /// Detected record length for model V10, in bytes; 0 means "no record
    /// structure found". The value travels in the payload (method 33) because the
    /// decoder cannot detect it - it does not have the bytes yet.
    pub record: usize,
    /// The first SSE stage is keyed on (previous byte, partial byte) instead of the
    /// previous byte alone: methods 34/35.
    pub sharp_apm: bool,
    /// Probe-only switches carried by method 41 (`[41][uvar exp][uvar mem][stream]`):
    /// bit0 = 2^22 match slots instead of the shipped budget, bit1 = a 2048-way
    /// mixer keyed on the match-length bucket as well as `c0`, bit2 = ten SSE
    /// buckets instead of six, bit3 = the mixer learning-rate warm-up schedule,
    /// bit4 = state counters, bit5 = ISSE, bit6 = pair counters, bit7 = the binary
    /// lane's V6 contexts, bit8 = a fourth SSE stage keyed on the byte the match
    /// model predicts, bit9 = that stage's weight knob (1 instead of 2), bit10 /
    /// bit11 / bit12 = 2^25 / 2^26 / 2^24 match slots instead of the shipped budget.
    /// Nothing in an archive ever emits 41; it exists so a sweep costs one rebuild
    /// instead of one rebuild per knob, and the payload is still self-describing.
    pub exp: u16,
    /// Second switch word for the probe channel (`METHOD_CM_EXPERIMENT`), because
    /// `exp` is full: bit0 = the second mixer layer, bit1 = the SSE stage keyed on
    /// (bit position, partial byte), bit2 = the SSE stage keyed on (match bucket,
    /// partial byte), bit3 = model V26's two extra byte contexts. Zero everywhere
    /// else, which is what every shipped method byte sets.
    pub exp2: u16,
    /// Third switch word for the probe channel: `exp` and `exp2` are both full (14
    /// and 15 live bits, masked to `0x7fff`), so a model experiment that needs a new
    /// switch uses this one. The *rate* experiments claimed it (an earlier sweep, `the measurement log`
    /// section 112): bits 0-2 are a signed mixer learning-rate delta (`1..=3` = -1..-3
    /// shifts, `5..=7` = +1..+3, `0` and `4` = unchanged), bits 3-4 add that many index
    /// units to a counter's visit count before the adaptation step is looked up (`+1`
    /// adapts one visit slower) and bits 5-6 subtract one each.
    ///
    /// The counter half applies to the **merged pair slot** only - what `V20`, `V24`, the
    /// layer lanes and `V29` read - because that is the scheme this round measured. Zero on
    /// every shipped method byte, which is why an `exp3 = 0` payload is byte-identical to
    /// the two-word form; `Model::V29` carries its own rate offset separately, so its
    /// payloads do not depend on this word.
    ///
    /// Bit 15 is the fourth-switch-word marker, the one bit above the `0x7fff` this word
    /// was accepted at before method 91 existed
    /// until a stage needed a home that `exp` and `exp2` no longer had.
    pub exp3: u16,
    /// Fourth switch word for the probe channel: the *long-context* experiments, which
    /// have no bit left in any of the three words above.
    ///
    /// `exp` and `exp2` carry fifteen live bits each and `exp3` spends twelve on the
    /// match-model switches (0-6 rates, 7/10 the continuing pointers, 8-9 the verify
    /// length, 11 the lane selector, 12/13 the bucket) and keeps bit 15 as the "a fourth
    /// word follows" marker, so the long-context family needed a word of its own. Bits:
    ///
    /// * 0 - an **order-8** hashed context as one more mixer input, into the model's own
    ///   counter table (`h_long[0]`).
    /// * 1 - the same for **order-12** (`h_long[1]`).
    /// * 2 - a **word-prefix** context: the current alphanumeric run *and the position
    ///   inside it*, which is the one thing the two shipped word contexts cannot see.
    /// * 3 - a **sparse skip-gram**: the bytes at distance 2, 4 and 8 as one context.
    /// * 4 - an order-8 context in a **dedicated 2^22-slot table** (`t_long`) instead of
    ///   the shared one, so the long context cannot dilute the six orders that win.
    /// * 5 - the same for order-12, in the same 2^22-slot table.
    ///
    /// Zero on every shipped method byte, which is why an `exp4 = 0` payload is
    /// byte-identical to the three-word form: the word is not written at all unless a bit
    /// is set (see `encode_experiment4`).
    pub exp4: u16,
    /// Whether the match tables scale to 2^24 slots instead of the shipped 2^20.
    ///
    /// The two tables are 4 MiB each at 2^20 and 64 MiB each at 2^24, which is the
    /// cheapest ratio in the model: measured on a 16 MiB versioned slice (CM V24,
    /// 2^27 counters) it is 1,069,104 -> 737,769 B, **-31 %**, and 0.04-0.15 % on six
    /// ordinary corpora (the measurement log §2.44). It travels as its own method byte rather
    /// than an `exp` bit because `decoder_mem_bytes` declares the match tables as a
    /// fixed term that `mem_bits_from_declared` subtracts to recover the counter size,
    /// so the table size has to be part of the method, which both sides already share.
    pub big_match: bool,
    /// The JSON member-value window (see [`JSON_WINDOW`]): two mixer inputs keyed on the
    /// member id of the JSON body being coded and on how far into that member's value the
    /// byte is. Probe-only, through `CM_PROBE_JSONVAL`, because every switch word is full -
    /// a shipped id would set this the way method 97's byte sets its three x86 bits.
    pub json_val: bool,
    /// Which second-order instruction context the [`X86_SECOND`] slot carries.
    ///
    /// Not a switch bit: the word has one bit left and four candidates were priced
    /// against it, so the *choice* travels exactly where a shipped lane's switches travel
    /// - in the method byte, derived by `method_x86b`. The field exists on `CmParams`
    /// because the probe channel needs to vary it inside one build (`CM_PROBE_X86B`), and
    /// because `CmModel` has to read the same value on both sides. Zero is "none", which
    /// is what a lane without the bit gets.
    pub x86b_kind: u8,
    /// Divisor of the mixer's **initial weight**, i.e. the gain the unit split is taken
    /// over: `w0 = 65536 / mix_gain`, where `0` means "the shipped value" (`n_in`, minus
    /// the x86 window - see [`Mixer::new_gain`]). A smaller figure is a *larger* initial
    /// weight.
    ///
    /// Measurement-only and carried by no payload bit: the probe header does not write it,
    /// so a probe payload coded with a nonzero value here does not decode back to its
    /// input. It exists because "is the initial gain worth a per-block constant" is a
    /// question about the *model*, not about a switch, and answering it must not need a
    /// method byte first. Zero everywhere a shipped lane or a shipped decoder builds
    /// parameters, which is what keeps every payload byte-identical.
    pub mix_gain: u32,
}

impl CmParams {
    /// The same parameters with `mem_bits` inside the range the decoder can
    /// reconstruct, so an encode never declares a table it cannot read back.
    pub fn clamped(&self) -> Self {
        let mut c = *self;
        c.mem_bits = c.mem_bits.clamp(16, 27);
        c
    }

    pub fn max() -> Self {
        // 2^24 counters. Measured at 1 MiB blocks against 2^22: `wiki4m` -0.73%,
        // `dickens` -0.53%, `samba` -0.42%, for +7% encode time (the table is
        // 32 MiB and has to be initialised per block) and a declared decoder
        // memory of ~37 MiB per concurrently decoding block. 2^23 is the middle
        // point (-0.4% ish, ~21 MiB) if a caller ever needs to bound extraction
        // memory harder; the payload declares whichever figure was used.
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 24,
            rate: 4,
            mixer_lr: 14,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }
    pub fn balanced() -> Self {
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 20,
            rate: 4,
            mixer_lr: 14,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }
    pub fn small() -> Self {
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 16,
            rate: 4,
            mixer_lr: 14,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }

    /// Counters and mixer tuned for text-like data (method 8), see
    /// [`METHOD_CM_TUNED`]. Memory is unchanged: only the adaptation rates differ.
    /// The blend the SSE sweep settled on: the `prev_byte` APM gets 5/9 of the
    /// weight, the mixer 1/9, the partial-byte APM 1/9 and the match APM 2/9.
    /// Measured against the equal average on every corpus class (see
    /// [`METHOD_CM_TUNED_V4_BLEND`]).
    pub const BLEND: [u32; 4] = [1, 5, 1, 2];

    /// Model V2 with both adaptation constants set for structured binary:
    /// counter rate 5, mixer rate 10. Measured best of a 3x3 sweep on `x-ray` and
    /// `osdb` (see [`METHOD_CM_WIDE_V2`]); on prose it is worse than both the
    /// default and the text-tuned pair, so it is a candidate to measure, not a
    /// default.
    pub fn wide() -> Self {
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 24,
            rate: 5,
            mixer_lr: 10,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }

    /// Model V2 with a slower mixer: the same counters as [`CmParams::max`], but
    /// the mixer takes `1/1024` of the error per step instead of `1/16384`. Best
    /// on structured binary (database dumps, 16-bit imaging), worst on prose - so
    /// it is a candidate the encoder measures rather than a default.
    pub fn slow() -> Self {
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 24,
            rate: 4,
            mixer_lr: 10,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }

    pub fn tuned() -> Self {
        Self {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 24,
            rate: 3,
            mixer_lr: 12,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        }
    }
}

/// Declared decoder memory for this method (counters + hash table + tables).
/// Bytes of tables a payload allocates that are neither the counter table nor the two
/// match tables: today only method 91's dedicated long-context table (`t_long`).
///
/// It has to be priced *on both sides*: `decoder_mem_bytes` adds it so the figure a
/// payload declares is what it holds, and `mem_bits_from_declared` subtracts it before
/// dividing, because a constant term left in the dividend is read back as extra
/// counter slots - at 2^16 a 8 MiB table recovered a 2^21-bit counter table and the
/// block decoded to rubbish.
fn extra_table_bytes(exp4: u16, x86b: u8) -> u64 {
    let long = if exp4 & LONG_DEDICATED != 0 {
        LONG_SLOTS as u64 * long_slot_bytes(exp4)
    } else {
        0
    };
    // The second-order window's branch-target cache (16 KiB), priced on both sides for the
    // same reason the long table is: a table that is allocated and not declared is read
    // back as counter slots. Keyed on the *kind* rather than on the bit, because only the
    // candidate that reads the cache allocates it - the lane that ships names a context
    // with no table of its own and must not declare one.
    let btb = if exp4 & X86_SECOND != 0 && x86b == X86B_BTB {
        BTB_BYTES
    } else {
        0
    };
    long + btb
}

pub fn decoder_mem_bytes(p: &CmParams) -> u64 {
    // Clamped for the same reason `CmModel::new` is: the declared figure is what the
    // decoder reconstructs the table size from, and it cannot reconstruct more than
    // `mem_bits_from_declared` allows, so an unclamped declaration is a payload that
    // does not round-trip.
    let slots: u64 = if p.big_match { 1 << 24 } else { 1 << 20 };
    (1u64 << p.mem_bits.clamp(16, MEM_BITS_MAX)) * p.model.slot_bytes()
        + slots * 4 * p.model.match_tables()
        + 64 * 1024
        + extra_table_bytes(p.exp4, p.x86b_kind)
}

/// Does this method byte carry the 2^24 match tables?
///
/// It has to be one function: the decoder reads the declared memory *before* it can
/// build the model, and the declared figure contains the match-table term, so the
/// memory derivation and the model builder must agree on `big_match`. An earlier sweep
/// silesia failure was this list existing twice and only one copy knowing about the
/// layered lanes: `mem_bits` came out two bits too large and the block decoded to
/// rubbish while its digest still matched the payload it was written from.
fn method_big_match(method: u8) -> bool {
    matches!(
        method,
        METHOD_CM_TUNED_V20_PAIR_BM
            | METHOD_CM_TUNED_V24_PAIR_BM
            | METHOD_CM_TUNED_V25_PAIR_BM_STATE
            | METHOD_CM_PAIR_LAYER_BM
            | METHOD_CM_SECOND_LAYER_BM
            | METHOD_CM_LINE_LAYER_BM
            | METHOD_CM_SECOND_LAYER_BM_MM
            | METHOD_CM_LINE_PAIR_BM_BUCKET
    )
}

/// The third switch word a method byte *is*: the match-model switches are part of what a
/// payload means, so a shipped lane carries them here rather than in an `exp` word the
/// payload does not have room for. Zero for every other method, which is why an archive
/// written before this function existed is unaffected.
fn method_exp3(method: u8) -> u16 {
    match method {
        METHOD_CM_LINE_PAIR_MM | METHOD_CM_SECOND_LAYER_BM_MM | METHOD_CM_LINE_COL_MM => {
            MM_CONTINUE | MM_CONTINUE2
        }
        METHOD_CM_LINE_COL_MM_WIDE => LINE_COL_MM_WIDE_EXP3,
        METHOD_CM_LINE_COL_MM_WIDE_LR => LINE_COL_MM_WIDE_EXP3,
        METHOD_CM_LINE_COL_MM_WIDE_LONG
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE
        | METHOD_CM_JSON_KEYS => LINE_COL_MM_WIDE_EXP3,
        METHOD_CM_LINE_PAIR_BM_BUCKET | METHOD_CM_LINE_PAIR_BUCKET => {
            MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET
        }
        METHOD_CM_LINE_COL_LAYER_BUCKET => MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET,
        _ => 0,
    }
}

/// The fourth switch word a method byte *is*: the long-context family, which has no
/// bit left in any of the three words above. Zero for every method but 91, so no
/// payload written before it existed changes by one byte.
fn method_exp4(method: u8) -> u16 {
    match method {
        METHOD_CM_LINE_COL_MM_WIDE_LONG => LINE_COL_MM_WIDE_LONG_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE => LINE_COL_MM_WIDE_LONG_AGREE_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE | METHOD_CM_JSON_KEYS => {
            LINE_COL_MM_WIDE_LONG_FINE_EXP4
        }
        METHOD_CM_LINE_COL_MM_WIDE_LONG_X86 => LINE_COL_MM_WIDE_LONG_X86_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28 => LINE_COL_MM_WIDE_LONG_TABLE28_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28 => LINE_COL_MM_WIDE_LONG_LR_TABLE28_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28 => LINE_COL_MM_WIDE_LONG_X86_TABLE28_EXP4,
        METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE => LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4,
        _ => 0,
    }
}

/// Which second-order instruction context a method byte *is* (`exp4` bit 15).
///
/// The fifth word has one bit and the ladder priced four contexts against it plus three
/// combinations, so the choice of which one an id means is a property of the id - exactly
/// where a shipped lane's switches live - and not a second switch in the payload. Zero for
/// every id that does not set the bit, so `CmModel` reads "no second-order context" from
/// the same place it reads everything else.
fn method_x86b(method: u8) -> u8 {
    match method {
        METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE => X86B_SHIPPED,
        _ => 0,
    }
}

/// Recover the counter-table size from the declared decoder memory.
///
/// `decoder_mem_bytes` is `slot_bytes(model) * 2^mem_bits` plus a constant term
/// (`4 * match_tables(model) * match slots` and 64 KiB), so the table size is the
/// declared figure minus those constants divided by the slot width. The result is
/// clamped to `16..=27` bits: a hostile header cannot make the decoder allocate more
/// than 256 MiB of counters, and a truncated one cannot make it allocate nothing.
fn mem_bits_from_declared(declared: u64, model: Model, big_match: bool, extra: u64) -> u32 {
    // The ceiling every id but 98 has: the one this function was written with, kept as
    // its own name so a caller that cannot see a method byte (a test, a probe) asks for
    // exactly what it always did.
    mem_bits_from_declared_up_to(declared, model, big_match, extra, MEM_BITS_SHIPPED_MAX)
}

/// [`mem_bits_from_declared`] with the ceiling spelled out, because one id (98) declares a
/// table one bit wider than every other one.
///
/// The ceiling is `mem_ceiling_for_method`'s, applied by both callers that hold a method
/// byte (`decode_inner` and `payload_params`), so the figure a payload declares and the
/// table the decoder builds cannot disagree about which ids may reach 2^28.
fn mem_bits_from_declared_up_to(
    declared: u64,
    model: Model,
    big_match: bool,
    extra: u64,
    ceiling: u32,
) -> u32 {
    let slots: u64 = if big_match { 1 << 24 } else { 1 << 20 };
    let fixed: u64 = slots * 4 * model.match_tables() + 64 * 1024 + extra;
    let per = declared.saturating_sub(fixed) / model.slot_bytes();
    let bits = 63 - per.max(1).leading_zeros();
    // 2^27 is the ceiling for every id but 98: a 32 MiB block puts two input bytes in
    // every slot of a 2^26 table and measured +1.2 % from doubling it (the measurement log
    // §22), so the larger table has to be expressible. The worst case a crafted header
    // can ask for is 256 MiB of counters plus 8 MiB of match tables per block, which the
    // reader turns into a concurrency limit through `declared_memory` - the clamp alone
    // would not bound a 24-thread extraction. Method 98's ceiling is 2^28 (1 GiB of
    // counters, 1.09 GiB of declared memory per block), which is why it is a method byte
    // of its own: a reader that does not know the id refuses it by name rather than
    // rebuilding a table half the size and mis-decoding the block.
    bits.clamp(16, ceiling)
}

/// The `exp`/`exp2` feature words a method byte *is*, for the lanes that carry their
/// switches in the byte instead of in the payload.
///
/// One table, used by `decode_inner` (so a payload decodes) and by
/// `declared_memory`/`model_bytes` (so its memory is priced). `None` means "the byte
/// carries no switches": either the model's own flags are the switches, or the payload
/// carries them (`METHOD_CM_EXPERIMENT`, which is refused before this is asked).
fn method_switches(method: u8) -> Option<(u16, u16)> {
    match method {
        METHOD_CM_TUNED_V24_STATE_PAIR | METHOD_CM_TUNED_V24_PAIR_BM => Some((V24_EXP, 0)),
        METHOD_CM_TUNED_V25_STATE_PAIR | METHOD_CM_TUNED_V25_PAIR_BM_STATE => {
            Some((V24_EXP | SELECTOR_EXP, 0))
        }
        METHOD_CM_TUNED_V25_LINE => Some((SELECTOR_EXP, 0)),
        METHOD_CM_SECOND_LAYER | METHOD_CM_SECOND_LAYER_BM => Some((LAYER_EXP, LAYER_EXP2)),
        METHOD_CM_LINE_LAYER | METHOD_CM_LINE_LAYER_BM => Some((SELECTOR_EXP, LAYER_EXP2)),
        METHOD_CM_PAIR_LAYER | METHOD_CM_PAIR_LAYER_BM => Some((0, LAYER_EXP2)),
        METHOD_CM_V27_INDIRECT => Some((0, 0x10)),
        METHOD_CM_LINE_IND
        | METHOD_CM_COLUMN
        | METHOD_CM_LINE_PAIR
        | METHOD_CM_LINE_TS
        | METHOD_CM_LINE_TS_LANE
        | METHOD_CM_LINE_TS_TPL
        | METHOD_CM_LINE_PAIR_MM
        | METHOD_CM_LINE_PAIR_BM_BUCKET
        | METHOD_CM_LINE_PAIR_BUCKET => Some((SELECTOR_EXP, 0x10)),
        METHOD_CM_SECOND_LAYER_BM_MM => Some((LAYER_EXP, LAYER_EXP2)),
        METHOD_CM_LINE_COL | METHOD_CM_LINE_COL_MM | METHOD_CM_LINE_COL_TS | METHOD_CM_COL_TS => {
            Some((SELECTOR_EXP, LINE_COL_EXP2))
        }
        // 84 is 83 plus the two probe bits for the wider sparse pair and the two-byte
        // indirect history, so its `exp2` word is the one difference between the ids.
        METHOD_CM_LINE_COL_MM_WIDE => Some((SELECTOR_EXP, LINE_COL_MM_WIDE_EXP2)),
        METHOD_CM_LINE_COL_MM_WIDE_LR => Some((LINE_COL_MM_WIDE_LR_EXP, LINE_COL_MM_WIDE_EXP2)),
        // 100 is 98's lane with the *first* word's `LR_CTX` bit set, so its rate words are
        // 88's `exp` and 84's `exp2`: the two ids it is a combination of contribute one
        // word each, and neither word is new.
        METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28 => {
            Some((LINE_COL_MM_WIDE_LR_EXP, LINE_COL_MM_WIDE_EXP2))
        }
        METHOD_CM_LINE_COL_LAYER_BUCKET => Some((SELECTOR_EXP, LINE_COL_LAYER_EXP2)),
        // 91 is 84 plus the long-context word, which lives in a switch word of its
        // own (`method_exp4`); the two it shares with 84 are 84's exactly.
        METHOD_CM_LINE_COL_MM_WIDE_LONG
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE
        | METHOD_CM_JSON_KEYS => Some((SELECTOR_EXP, LINE_COL_MM_WIDE_EXP2)),
        _ => None,
    }
}

/// Bytes of tables `CmModel::new` allocates for `p`, which is what the reader's budget
/// has to divide.
///
/// The payload's own figure is *not* this number: it is `decoder_mem_bytes`, which prices
/// the counter table from the *model's* slot width. Three shipped lanes keep a wider slot
/// than their model says - `t_pair` is a `u32` per slot (4 B) on every `pair_mode` lane
/// (`V20`, and `V11` carrying `exp` bit 6), and `state_mode` with ISSE keeps a 2-byte
/// probability table *and* a 1-byte history table - so the declared figure under-priced
/// them by 1.5-1.6x and the reader admitted that many more blocks than the budget allows.
/// Counting what is allocated, in one place, is the only version of this that cannot
/// drift from `CmModel::new`.
fn model_bytes(p: &CmParams) -> u64 {
    // The widest table any id may name, not `clamped()`'s shipped 2^27: this is a
    // *pricing* function, and method 98's 2^28 pass is 1.09 GiB. Pricing it at 2^27
    // would hand the reader more concurrent 2^28 blocks than the budget allows, which is
    // the over-commit the pool exists to stop.
    let mut wide = *p;
    wide.mem_bits = wide.mem_bits.clamp(16, MEM_BITS_MAX);
    let p = &wide;
    let size = 1u64 << p.mem_bits;
    let state_mode = p.model.state_counters() || p.exp & 16 != 0;
    let pair_mode = p.model.pair_counters() || (state_mode && p.exp & 64 != 0);
    let isse = !pair_mode && state_mode && p.exp & 32 != 0;
    let t8 = p.exp2 & 0x400 != 0 && !pair_mode && !state_mode;
    let mut bytes = 0u64;
    // Exactly the predicates `CmModel::new` uses, in the same order, so one of these
    // four tables exists and the others are empty vectors.
    if !(pair_mode || (state_mode && !isse) || ((p.exp2 & 0x400 != 0) && !state_mode && !isse)) {
        bytes += size * 2; // t: Vec<u16>
    }
    if t8 {
        bytes += size; // t8: Vec<u8>
    }
    if state_mode && !pair_mode {
        bytes += size; // t_state: Vec<u8>, allocated beside `t` when `isse` is set
    }
    if pair_mode {
        bytes += size * 4; // t_pair: Vec<u32>
    }
    bytes += (SM_GROUPS * 256 * 2) as u64; // sm
    bytes += (SM_GROUPS * 2 * 4) as u64; // w_isse
    if p.exp2 & 0x10 != 0 {
        bytes += 1 << 16; // ind
    }
    if p.exp2 & 0x100 != 0 {
        bytes += 2 << 16; // ind16
    }
    if p.exp4 & LONG_DEDICATED != 0 {
        // `t_long` (or `t_fine`, the same slots under a finer layout): two bytes a slot,
        // four when the state is a counter pair or a deeper count.
        bytes += LONG_SLOTS as u64 * long_slot_bytes(p.exp4);
    }
    if p.exp2 & 0x4000 != 0 {
        bytes += 1 << 16; // ind_word
    }
    if p.exp2 & 0x2000 != 0 {
        bytes += 16 * 2 * 8 * 2; // sm_match
    }
    if p.exp2 & 0x1000 != 0 {
        // Second first-layer mixer (`exp2` bit 12): `mixer_b` is built with the first
        // mixer's context count and input count, and its weights are `i32`, so it costs
        // exactly what the first one does. `MIXER_BYTES_MAX` is a ceiling for the *first*
        // mixer plus the SSE stages; without this term a payload that sets the bit
        // under-reports its own allocation by ~3.5 MiB and the reader divides its budget
        // by the wrong figure.
        let ctxs: u64 = if p.exp & 32 != 0 {
            32768
        } else if p.exp & 2 != 0 {
            2048
        } else {
            512
        };
        let n_in = p.model.n_inputs() as u64
            + if p.exp2 & (0x1f0 | 0x4000) != 0 {
                10
            } else {
                0
            }
            + if p.exp4 & EXP4_MASK != 0 {
                LONG_WINDOW as u64
            } else {
                0
            }
            + if p.exp4 & X86_MASK != 0 {
                X86_WINDOW as u64
            } else {
                0
            }
            + if p.exp4 & X86_MASK != 0 && p.exp4 & X86_SECOND != 0 {
                X86_SECOND_WINDOW as u64
            } else {
                0
            };
        bytes += ctxs * n_in * 4;
    }
    // Both match tables are allocated unconditionally, and `match_bits_for` follows the
    // clamped table size rather than the declared figure.
    bytes + 2 * 4 * (1u64 << match_bits_for(&p)) + MIXER_BYTES_MAX
}

/// Mixers and APM stages: bounded by 32768 context sets of `n_in` weights, a few MiB at
/// most, and too fiddly to reproduce term by term - a ceiling is what a budget wants.
const MIXER_BYTES_MAX: u64 = 4 << 20;

/// Bytes one CM candidate holds at `mem_bits`, which is what the writer's pool has to
/// reserve before it starts a pass.
///
/// `pairs` picks the lane family: `true` is the 32-bit `t_pair` layout the winning
/// V20/V24/layer lanes use (4 B per slot), `false` the 2-byte probability table of the
/// V11 lanes. Both are exact, so a caller that knows which candidates it will run can
/// sum them instead of taking the wider one for all of them.
pub fn candidate_bytes(mem_bits: u32, big_match: bool, pairs: bool) -> u64 {
    let mut p = CmParams::max();
    p.mem_bits = mem_bits;
    p.big_match = big_match;
    if pairs {
        // `state_mode && exp bit 6` is `pair_mode`: one 32-bit slot per context, which is
        // the layout `t_pair` allocates and the reason a pair lane costs twice a V11.
        p.exp = 16 | 64;
    }
    model_bytes(&p)
}

/// Bytes of decoder memory a CM payload declares, or 0 for a non-CM payload.
///
/// The reader uses this to bound how many blocks it decodes at once: the figure
/// lives in the payload, so the alternative would be to trust the thread count and
/// let a crafted archive declaring the 2^27 ceiling for every block exhaust memory.
/// A payload that cannot be parsed reports the ceiling rather than zero, so a
/// malformed prefix can only reduce concurrency.
pub fn declared_memory(payload: &[u8]) -> u64 {
    let Some(&method) = payload.first() else {
        return u64::MAX;
    };
    if method == METHOD_CM_EXPERIMENT {
        // Probe-only layout with its own switch byte; not emitted by any lane.
        return u64::MAX;
    }
    let filtered = matches!(
        method,
        METHOD_CM_FILTERED | METHOD_CM_V2_FILTERED | METHOD_CM_V3_FILTERED | METHOD_CM_V4_FILTERED
    );
    let mut hpos = 1 + filtered as usize;
    // The two dictionary methods put `[dict id][dict len]` between the method byte
    // and the memory figure. Reading the id as if it were the figure reported 0 or 1
    // for them, and the reader divides its budget by exactly this number to decide
    // how many blocks may decode at once - so those payloads ran at full thread
    // count no matter what they declared.
    if matches!(method, METHOD_CM_DICT | METHOD_CM_DICT_PAIR) {
        match crate::varint::read_varint(payload, &mut hpos) {
            Ok(_id) => {}
            Err(_) => return u64::MAX,
        }
        match crate::varint::read_varint(payload, &mut hpos) {
            Ok(_len) => {}
            Err(_) => return u64::MAX,
        }
    }
    let Ok(declared) = crate::varint::read_varint(payload, &mut hpos) else {
        return u64::MAX;
    };
    // The *allocation*, not the payload's self-declaration: at a small table size the
    // declared figure prices 2^20 match slots whatever `match_bits_for` will build
    // (8 MiB against 0.5 MiB at 2^18), so it is not a usable upper bound at either end.
    // `mem_bits` is clamped to 16..=27 by `mem_bits_from_declared`, so a forged figure
    // still prices a real, bounded model.
    //
    // Never below the figure the payload itself carries, though: an archive written
    // before this function existed declares what its *encoder* reserved, which for a
    // lane whose header byte does not name the counter width can be the larger of the
    // two. Pricing below it would hand the reader more concurrent blocks than the
    // writer's own accounting assumed, which is the over-commit this whole path exists
    // to stop. `max` is the only reading that keeps both promises - the model that will
    // be allocated *and* the number the writer reserved against.
    match payload_params(method, declared) {
        Some(p) => model_bytes(&p).max(declared),
        None => u64::MAX,
    }
}

/// The parameters `decode_inner` will build for `method` whose payload declared
/// `declared` bytes. One derivation, so the figure the reader divides its budget by is
/// the model the decoder actually builds.
fn payload_params(method: u8, declared: u64) -> Option<CmParams> {
    let model = model_for_method(method).ok()?;
    let big_match = method_big_match(method);
    let mut p = params_for_method(method).unwrap_or_else(CmParams::max);
    p.model = model;
    p.big_match = big_match;
    p.mem_bits = mem_bits_from_declared_up_to(
        declared,
        model,
        big_match,
        extra_table_bytes(method_exp4(method), method_x86b(method)),
        mem_ceiling_for_method(method),
    );
    if let Some((exp, exp2)) = method_switches(method) {
        p.exp = exp;
        p.exp2 = exp2;
        // The third word travels with the other two: a byte that carries no switches
        // leaves `exp3` at zero, and the probe method's own `exp3` (read from its
        // payload) is never overwritten by this.
        p.exp3 = method_exp3(method);
        p.exp4 = method_exp4(method);
        // The context behind bit 15 travels with the rest: it decides whether the
        // second-order slot reads a table (`X86B_BTB`) or the shared counter table, and
        // `mem_bits_from_declared` above already subtracted that term.
        p.x86b_kind = method_x86b(method);
    }
    Some(p)
}

// --------------------------------------------------------------- log/stretch

/// `log2(x) * 4096` for `x >= 1`, integer-only (repeated squaring).
fn log2_fp12(x: u32) -> i64 {
    if x == 0 {
        return -16 << 12;
    }
    let e = 31 - x.leading_zeros() as i64;
    let mut m = ((x as u64) << 12) >> e; // in [4096, 8192)
    let mut frac = 0i64;
    for _ in 0..12 {
        m = (m * m) >> 12;
        frac <<= 1;
        if m >= (2 << 12) {
            m >>= 1;
            frac |= 1;
        }
    }
    (e << 12) + frac
}

pub(crate) struct Tables {
    stretch: [i16; P_MAX as usize],
    squash: [u16; 4096],
}

fn build_tables() -> Tables {
    let mut stretch = [0i16; P_MAX as usize];
    // stretch(p) = 256 * ln(p / (4096 - p)); 256*ln2 = 177.4457
    for (p, slot) in stretch.iter_mut().enumerate().skip(1) {
        let lg = log2_fp12(p as u32) - log2_fp12((P_MAX as usize - p) as u32);
        *slot = (((lg * 177) >> 12).clamp(-2047, 2047)) as i16;
    }
    // squash is the inverse of stretch over the same integer scale
    let mut squash = [0u16; 4096];
    let mut p = 1usize;
    for x in -2047..=2047i32 {
        while p < P_MAX as usize - 1 && (stretch[p] as i32) < x {
            p += 1;
        }
        squash[(x + 2048) as usize] = p as u16;
    }
    Tables { stretch, squash }
}

impl Tables {
    #[inline]
    pub(crate) fn stretch(&self, p: u32) -> i32 {
        self.stretch[(p.min(P_MAX - 1)) as usize] as i32
    }
    #[inline]
    pub(crate) fn squash(&self, x: i32) -> u32 {
        self.squash[(x.clamp(-2047, 2047) + 2048) as usize] as u32
    }
}

static TABLES: std::sync::OnceLock<Tables> = std::sync::OnceLock::new();

pub(crate) fn tables() -> &'static Tables {
    TABLES.get_or_init(build_tables)
}

// -------------------------------------------------------------------- APM/SSE

struct Apm {
    t: Vec<u16>,
    base: usize,
    idx: usize,
    /// Contexts in `t`, kept because `pp` runs three or four times per coded *bit* and
    /// `t.len() / 33` is an integer division in the middle of the hottest loop in the
    /// codec - about thirty of them per byte once the stages are counted.
    ctxs: usize,
    /// Adaptation rate: each bucket moves `1/2^rate` of the way per update.
    /// Decoder behaviour, so it travels with the parameters (and therefore in
    /// the method byte, like the counter and mixer rates).
    rate: u32,
}

impl Apm {
    /// 33 buckets indexed along the *stretch* axis, so each must be initialised
    /// to the probability that stretch value corresponds to. Initialising them
    /// linearly in probability (the obvious mistake) maps stretch 290 (p=0.75)
    /// to 0.56 and flattens every confident prediction back toward 0.5.
    fn new(tb: &Tables, contexts: usize, rate: u32) -> Self {
        let mut t = vec![0u16; contexts * 33];
        for chunk in t.chunks_mut(33) {
            for (i, v) in chunk.iter_mut().enumerate() {
                let x = (i as i32 - 16) * 128;
                *v = (tb.squash(x) * 16).min(65535) as u16;
            }
        }
        Self {
            t,
            base: 0,
            idx: 0,
            ctxs: contexts,
            rate,
        }
    }

    #[inline]
    fn pp(&mut self, tb: &Tables, pr: u32, ctx: usize) -> u32 {
        let s = (tb.stretch(pr) + 2048).clamp(0, 4095) as usize;
        self.base = ctx.min(self.ctxs - 1) * 33;
        self.idx = (s >> 7).min(31);
        let w = (s & 127) as u32;
        let a = self.t[self.base + self.idx] as u32;
        let b = self.t[self.base + self.idx + 1] as u32;
        (((a * (128 - w)) + (b * w)) >> 11).clamp(1, P_MAX - 1)
    }

    #[inline]
    fn update(&mut self, bit: u32) {
        // Buckets hold P(bit == 1) in 16-bit units: `pp` indexes them along the
        // stretch axis and returns 12-bit P(1), and `new` initialises them in
        // the same space. Storing P(0) here adapts the map in the wrong
        // direction and makes long inputs *worse*.
        let g: i32 = if bit == 1 { 65535 } else { 0 };
        for slot in [self.base + self.idx, self.base + self.idx + 1] {
            let v = self.t[slot] as i32;
            self.t[slot] = (v + ((g - v) >> self.rate)) as u16;
        }
    }
}

// --------------------------------------------------------------------- mixer

struct Mixer {
    w: Vec<i32>,
    n: usize,
    /// Contexts in `w`: `w.len() / n`, kept so `mix` does not divide per coded bit.
    ctxs: usize,
    base: usize,
    /// The context the last `mix` used, after the clamp. `update` needs it to look up
    /// that context's own learning rate (`exp3` bit 9) without rebuilding the selector.
    last_ctx: usize,
    inputs: [i32; MAXINPUTS],
    pr: u32,
}

impl Mixer {
    /// `n` is the number of live inputs, so the weight vector stride follows the
    /// model: V1/V2 use 10, V3 uses 11.
    fn new(contexts: usize, n: usize) -> Self {
        Self::new_gain(contexts, n, n)
    }

    /// The same, with the initial weight set from a **gain** rather than from the stride.
    ///
    /// The initial weight splits unit gain across the inputs (lpaq1 does the same), so it
    /// is `1/n`; a probe window that reserves slots it may not fill would therefore move
    /// the first prediction of *every* input, which is a change to the model rather than to
    /// the feature. `gain` is the number of inputs the split is taken over - the stride
    /// minus the reserved-but-empty slots - so a lane that sets no x86 bit gets exactly the
    /// weight it had, and a lane that sets one gets that same weight for the inputs it
    /// already had.
    fn new_gain(contexts: usize, n: usize, gain: usize) -> Self {
        let w0 = (1 << 16) / gain.max(1) as i32;
        Self {
            w: vec![w0; contexts * n],
            n,
            ctxs: contexts,
            base: 0,
            last_ctx: 0,
            inputs: [0; MAXINPUTS],
            pr: P_MAX / 2,
        }
    }

    #[inline]
    fn mix(&mut self, tb: &Tables, ctx: usize) -> u32 {
        // Measurement only (`variant::V_MIX_DOT`): `n` is fixed by the model for the whole
        // block, but the loop below runs against a runtime length, so nothing can be
        // unrolled. One branch on the value, taken once per coded bit, buys a loop whose
        // trip count the compiler knows.
        if variant::on(variant::V_MIX_DOT) {
            match self.n {
                15 => return self.mix_n::<15>(tb, ctx),
                17 => return self.mix_n::<17>(tb, ctx),
                20 => return self.mix_n::<20>(tb, ctx),
                22 => return self.mix_n::<22>(tb, ctx),
                25 => return self.mix_n::<25>(tb, ctx),
                _ => {}
            }
        }
        self.last_ctx = ctx.min(self.ctxs - 1);
        self.base = self.last_ctx * self.n;
        if ablate::on(ablate::MIX) {
            self.pr = P_MAX / 2;
            return P_MAX / 2;
        }
        // Four partial sums: the products are independent, so the compiler gets four
        // chains of dependent adds instead of one. The weights are i32 and the inputs
        // are stretch units (+-2047), so a product needs i64 and the sum of a hundred
        // of them certainly does.
        let n = self.n;
        let w = &self.w[self.base..self.base + n];
        let inp = &self.inputs[..n];
        let mut d0: i64 = 0;
        let mut d1: i64 = 0;
        let mut d2: i64 = 0;
        let mut d3: i64 = 0;
        let mut i = 0usize;
        while i + 3 < n {
            d0 += (w[i] as i64) * (inp[i] as i64);
            d1 += (w[i + 1] as i64) * (inp[i + 1] as i64);
            d2 += (w[i + 2] as i64) * (inp[i + 2] as i64);
            d3 += (w[i + 3] as i64) * (inp[i + 3] as i64);
            i += 4;
        }
        while i < n {
            d0 += (w[i] as i64) * (inp[i] as i64);
            i += 1;
        }
        let dot = (d0 + d1) + (d2 + d3);
        let p = tb.squash((dot >> 16) as i32);
        self.pr = p;
        p
    }

    /// `mix` with the input count a constant, so the dot product is a straight-line
    /// multiply-add chain instead of a loop with a bound the compiler cannot see.
    #[inline]
    fn mix_n<const N: usize>(&mut self, tb: &Tables, ctx: usize) -> u32 {
        self.last_ctx = ctx.min(self.ctxs - 1);
        self.base = self.last_ctx * N;
        if ablate::on(ablate::MIX) {
            self.pr = P_MAX / 2;
            return P_MAX / 2;
        }
        let w = &self.w[self.base..self.base + N];
        let inp = &self.inputs[..N];
        let mut d0: i64 = 0;
        let mut d1: i64 = 0;
        let mut d2: i64 = 0;
        let mut d3: i64 = 0;
        let mut i = 0usize;
        while i + 3 < N {
            d0 += (w[i] as i64) * (inp[i] as i64);
            d1 += (w[i + 1] as i64) * (inp[i + 1] as i64);
            d2 += (w[i + 2] as i64) * (inp[i + 2] as i64);
            d3 += (w[i + 3] as i64) * (inp[i + 3] as i64);
            i += 4;
        }
        while i < N {
            d0 += (w[i] as i64) * (inp[i] as i64);
            i += 1;
        }
        let dot = (d0 + d1) + (d2 + d3);
        let p = tb.squash((dot >> 16) as i32);
        self.pr = p;
        p
    }

    /// `update` with the input count a constant.
    #[inline]
    fn update_n<const N: usize>(&mut self, bit: u32, lr_shift: u32) {
        if ablate::on(ablate::MIX) {
            return;
        }
        let err = ((bit as i32) << PROB_BITS) - self.pr as i32;
        for i in 0..N {
            let delta = (self.inputs[i] * err) >> lr_shift;
            let w = &mut self.w[self.base + i];
            *w = (*w + delta).clamp(-(1 << 21), 1 << 21);
        }
    }

    #[inline]
    fn update(&mut self, bit: u32, lr_shift: u32) {
        if variant::on(variant::V_MIX_UPD) {
            match self.n {
                15 => return self.update_n::<15>(bit, lr_shift),
                17 => return self.update_n::<17>(bit, lr_shift),
                20 => return self.update_n::<20>(bit, lr_shift),
                22 => return self.update_n::<22>(bit, lr_shift),
                25 => return self.update_n::<25>(bit, lr_shift),
                _ => {}
            }
        }
        if ablate::on(ablate::MIX) {
            return;
        }
        let err = ((bit as i32) << PROB_BITS) - self.pr as i32;
        for i in 0..self.n {
            // err is in 1/4096, inputs in stretch units, weights in Q16:
            // a shift of 14 gives roughly lpaq1's effective learning rate.
            let delta = (self.inputs[i] * err) >> lr_shift;
            self.w[self.base + i] = (self.w[self.base + i] + delta).clamp(-(1 << 21), 1 << 21);
        }
    }
}

// --------------------------------------------------------------------- model

pub struct CmModel {
    tb: &'static Tables,
    model: Model,
    rate: u32,
    mixer_lr: u32,
    match_conf: i32,
    sse_weights: [u32; 4],
    adaptive: bool,
    /// First SSE stage keyed on (b1, c0): methods 34/35.
    sharp_apm: bool,
    /// Per-context mixer learning rate ([`LR_CTX`], `exp` bit 14).
    lr_ctx: bool,
    /// Its schedule: the two warm knees and the cool one, from `CmParams`.
    lr_sched: [u8; 3],
    /// The fast step the two warm regions use.
    lr_step: u32,
    t: Vec<u16>,
    /// Bit-history counters (`exp` bit 4): one byte of `(n0 << 4) | n1` per slot.
    t_state: Vec<u8>,
    /// Eight-bit probability counters (`exp2` bit 9): one byte per slot, so the table is
    /// half the memory and half the cache traffic of the 16-bit one. The trade is that
    /// a byte has no room for the count nibble that makes the 16-bit counter adapt fast
    /// at first and slow later, so the step is a fixed shift.
    t8: Vec<u8>,
    /// Shift for the eight-bit counter (`exp2` bit 10 picks 5 instead of 4).
    shift8: u32,
    /// One 256-entry StateMap per context group: the ICM's second table. A single
    /// shared map does not work - it is dominated by whichever contexts update most
    /// often and lost 7.6 % on the record model - so each context gets its own.
    sm: Vec<u16>,
    state_mode: bool,
    /// ISSE (`exp` bit 5): both tables live and a learned two-input mix per
    /// context group, `w_isse[g*2..g*2+2]`, weighs the probability table against
    /// the state map. Q16 weights, one unit of gain split across the two inputs.
    isse: bool,
    pair_mode: bool,
    /// The 12-bit estimate `pair_mix` produced for each input during `predict`.
    ///
    /// `bump`'s pair branch used to recompute the blend - a second `sm` read, the
    /// same multiply, two clamps - to recover the very probability the mixer had
    /// just been handed. `Cell` keeps `SlotRead` a shared borrow, so recording it
    /// inside the read does not turn the input loop into `&mut self`.
    pred: [std::cell::Cell<u32>; SM_GROUPS],
    /// The StateMap cell each group read during `predict`, for the same reason `pred` is
    /// here: `bump_pair` reads the very cell `pair_mix` just read, and a group's 256-cell
    /// window is disjoint from every other group's, so nothing can have moved it in
    /// between. Measurement-only until `variant::V_TRAIN_STASH` is settled.
    sm_v: [std::cell::Cell<u16>; SM_GROUPS],
    w_isse: Vec<i32>,
    /// `exp` bits 5+6: one 32-bit slot per context holding both counters, so an
    /// input touches one random cache line instead of two. Layout
    /// `(state << 16) | (p12 << 4) | count`.
    t_pair: Vec<u32>,
    mask: usize,
    /// Index of the counter each *predict* probe used, by context group.
    ///
    /// `update` has to bump exactly the slots `predict` read, and the index is
    /// `(hash ^ c0 * K) & mask` with a `c0` that does not change between the two
    /// calls (`update` shifts `c0` at its very end). Recomputing it therefore does
    /// the same twelve 32-bit multiplies per coded bit twice; this array carries the
    /// answer across instead. Only groups up to `nord + 5` are cached (the orders,
    /// the two word contexts, order-0, sparse and the two stride contexts - the
    /// twelve probes the shipped V11/V20/V23 lanes make); every later group keeps
    /// recomputing, so a probe-only family cannot read a stale slot.
    probe_idx: [usize; MAXINPUTS],
    h: [u32; MAXORDERS],
    h_sparse: u32,
    /// V5 contexts: bytes at (-8, -16) and at (-1, -4).
    h_stride: u32,
    h_skip: u32,
    /// V10: record-length contexts and the length itself.
    record: usize,
    h_rec1: u32,
    h_rec2: u32,
    h_rec3: u32,
    /// V23: the column-aligned hashes of the previous line.
    h_line: [u32; 2],
    /// Where the current line starts, and where the line before it starts.
    line_start: usize,
    prev_line_start: usize,
    /// Where the line before *that* one starts: the column model of `exp2` bit 7
    /// looks two lines back as well as one.
    prev2_line_start: usize,
    /// Indirect model (`exp2` bit 4): the byte that last followed each order-2 and
    /// order-4 context, kept in a 2^16-slot table indexed by the context hash. The
    /// model then codes `(context, that byte)` - the same trick as the "indirect"
    /// model of the PAQ line, and the reason it pays is that a context's *outcome
    /// history* generalises where the context itself is too sparse.
    ind: Vec<u8>,
    ind_mask: usize,
    /// Slot the two indirect models will write when the current byte is done.
    ind_pending: [usize; 3],
    /// The two-byte variant (`exp2` bit 8): the history of what followed each
    /// order-2 context, two bytes deep, so the model sees the context's *outcome*
    /// rather than a single remembered byte.
    ind16: Vec<u16>,
    /// Model contexts built from (context hash, remembered byte).
    h_ind: [u32; 3],
    /// Long-context hashes (`exp4` bits 0 and 1): an order-8 and an order-12 context,
    /// hashed into the counter table the six short orders share.
    h_long: [u32; 2],
    /// The causal x86-64 sweep the four `exp4` bits 11-14 read, and the slot hashes it
    /// produced for the byte about to be coded. `x86_live[k]` is false where slot `k`'s
    /// precondition does not hold, which makes the input zero instead of a constant.
    x86: crate::x86ctx::State,
    /// The JSON member-value window ([`JSON_WINDOW`]): whether it is on, the last member id
    /// seen, how far into that member's value the reader is, a rolling hash of the value's
    /// own bytes, and the two slot hashes they produce.
    json_val: bool,
    j_id: u32,
    j_pos: u32,
    j_hash: u32,
    h_json: [u32; JSON_WINDOW],
    /// First mixer input of the window, resolved once in `new` so the bit loop never has to
    /// re-derive which windows are allocated ahead of it.
    json_base: usize,
    h_x86: [u32; 4 + X86_SECOND_WINDOW],
    x86_live: [bool; 4 + X86_SECOND_WINDOW],
    /// Which second-order context slot 4 carries ([`X86_SECOND`]); `0` when the window is
    /// off, which is every lane but the one id that names one.
    x86b_kind: u8,
    /// The branch-target cache candidate ([`X86B_BTB`]): the last target seen per call-site
    /// fingerprint, `0` meaning "no target here yet".
    ///
    /// Allocated only when the id names that candidate, and declared to the reader
    /// ([`BTB_BYTES`]) rather than carried silently.
    btb: Vec<u32>,
    /// Word-prefix context (`exp4` bit 2): the current alphanumeric run joined with
    /// how many bytes into it the model already is.
    h_wordpos: u32,
    /// Bytes into the current word, for the prefix context above.
    word_pos: u32,
    /// Sparse skip-gram (`exp4` bit 3): the bytes at distance 2, 4 and 8.
    h_skipgram: u32,
    /// Dedicated long-context counters (`exp4` bits 4/5): 2^22 slots of the same
    /// `(p12 << 4) | count` layout the plain table keeps, in a table of their own so
    /// a long context cannot evict a short one. Empty unless a bit asks for it, and also
    /// empty when a finer layout is asked for - the state then lives in `t_fine`.
    t_long: Vec<u16>,
    /// The same slots under a **finer layout** (`exp4` bits 6-8): four bytes a slot when
    /// the layout is a counter pair or a deeper count. Only one of the two tables is
    /// ever allocated, so a payload pays for one long-context table and not two.
    t_fine: Vec<u32>,
    /// Which of them, `long_layout`'s answer resolved once at construction.
    long_fine: u8,
    /// The schedule offset the deeper count applies, i.e. `adapt_recip`'s own offset, so a
    /// model that shifts every other counter shifts this one by the same number of steps.
    long_rate_off: i32,
    /// The slot each dedicated long context read this bit, for `train`.
    long_idx: [usize; 2],
    /// Two more sparse contexts (`exp2` bit 5): the (1,2,4) triple and the (2,5) pair.
    h_sparse2: [u32; 2],
    /// Column contexts (`exp2` bit 7): (column, one line back) and (column, two lines
    /// back).
    h_col: [u32; 2],
    /// First mixer-input index the probe switches may use: one past the model's own
    /// inputs, so a model never has to reserve slots for a feature it does not have.
    base_exp: usize,
    /// PAQ's count-discount rule (`exp2` bit 6): halve the opposite count once it
    /// is *stale evidence* (above 2) instead of waiting until it fills the nibble.
    discount_early: bool,
    /// Probe switches (method 41): see [`CmParams::exp`].
    exp: u16,
    /// Fourth switch word: the long-context family (see [`CmParams::exp4`]).
    exp4: u16,
    /// Experimental wider sparse family (measurement only).
    h_extra: [u32; 4],
    n_extra: usize,
    /// Rolling hash of the current alphanumeric run, case-folded.
    word_hash: u32,
    /// Hash of the previous completed word plus the current partial one.
    word_pair: u32,
    prev_word: u32,
    match_h: Vec<u32>,
    match_mask: usize,
    /// Candidates per bucket when [`MM_BUCKET`]/[`MM_BUCKET2`] is on, zero when off.
    /// `match_h` is read as `1 << match_bits` slots either way: the bucket index is
    /// `log2(depth)` hash bits shorter, so the table is the same size and no payload
    /// declaring this switch allocates more.
    match_bucket: usize,
    /// `(1 << match_bits) / match_bucket - 1`; zero when the bucket is off.
    match_bucket_mask: usize,
    match_pos: usize,
    match_len: usize,
    match_byte: u8,
    match_ok: bool,
    /// Does this model carry the live pointer forward (see [`MM_CONTINUE`])?
    match_continue: bool,
    /// Verified length a fresh hash hit needs before it is trusted ([`MM_VERIFY`]).
    match_min: usize,
    /// Does the second candidate carry its pointer forward as well ([`MM_CONTINUE2`])?
    match2_continue: bool,
    // Second match model (V4): a 12-byte hash, so its matches are longer and
    // more reliable but rarer.
    match2_h: Vec<u32>,
    match2_mask: usize,
    match2_pos: usize,
    match2_len: usize,
    match2_byte: u8,
    match2_ok: bool,
    bitpos: u32,
    /// Bytes coded so far, for the learning-rate schedule of `exp` bit 3.
    seen: usize,
    prev_byte: u8,
    c0: u32,
    mixer: Mixer,
    /// Indirect *word* model (`exp2` bit 14): the byte that last followed each complete
    /// word, keyed by the word hash, used as the context of one more input. The same idea
    /// as the indirect model, on the one context a text coder cares about most.
    ind_word: Vec<u8>,
    ind_word_pending: usize,
    h_word_ind: u32,
    /// Learned match confidence (`exp2` bit 13): a StateMap keyed on
    /// `(match-length bucket, expected bit, bit position)` replaces the hand-tuned linear
    /// `conf = len * match_conf + 128`, so the model learns how much to trust a match of
    /// each length at each point inside a byte instead of being told.
    sm_match: Vec<u16>,
    sm_match_idx: usize,
    /// Second first-layer mixer (`exp2` bit 12): the same input vector, a different
    /// context set, its output averaged with the first mixer's. Two mixers disagreeing
    /// about how much to trust an input is information an SSE stage cannot recover,
    /// because both are already past the squash.
    mixer_b: Mixer,
    apm1: Apm,
    apm2: Apm,
    apm3: Apm,
    /// Third switch word (`exp3`, resolved): the *rate* experiments, which the first two
    /// words have no room for. Bits 0-2 are a signed mixer learning-rate delta, applied
    /// to `mixer_lr` in `new`; bits 3-4 are the offset below. Zero on every shipped
    /// method byte, which is why an `exp3 = 0` payload is byte-identical to the two-word
    /// form.
    ///
    /// [`ADAPT_RECIP`] with `model.sm_rate_off()` and the probe channel's `exp3` rate
    /// word already folded in.
    ///
    /// The offset is a property of the *model*, so it is applied to the table once at
    /// construction instead of as an add and a clamp inside the bit loop: the merged-slot
    /// update keeps the single indexed load it had, which is what an earlier sweep +14.6 %
    /// per-bit-divide result says this loop cannot afford.
    adapt_recip: [i32; 16],
    /// Second switch word (`exp2`): the stages the probe channel adds on top of the
    /// shipped model, see `CmParams::exp2`.
    exp2: u16,
    /// Second mixer layer: a learned combination of the first mixer's output and the
    /// three or four SSE stages, instead of the plain average `sse_weights` gives.
    /// Keyed on (match bucket, previous byte's high nibble, bit position).
    mixer2: Mixer,
    /// SSE stage keyed on (bit position, partial byte) - 2048 contexts, `exp2` bit1.
    apm4: Apm,
    /// SSE stage keyed on (match bucket, partial byte) - 1792 contexts, `exp2` bit2.
    apm5: Apm,
    /// Visit count per first-mixer context, for [`LR_CTX`]. Empty unless the bit is set.
    mix_hits: Vec<u8>,
    /// Fourth SSE stage keyed on the *byte the match model predicts* (`exp` bit 4).
    /// The third stage only knows how many bytes have matched so far, which cannot
    /// distinguish "matches 30 bytes and expects `,`" from "matches 30 bytes and
    /// expects `9`". 256 * 256 cells, allocated only when the bit is set.
    apm_mb: Apm,
    /// Fifth SSE stage, the one keyed on the first layer's *agreement* with the match
    /// model ([`AGREE_APM`], `exp4` bit 6): seventeen agreement/confidence codes times
    /// the partial byte. Allocation is one cell unless the bit is set, so the ceiling
    /// `model_bytes` charges the APM family against is not paid by lanes that do not ask.
    apm_agree: Apm,
}

#[inline]
fn hash_history(data: &[u8], pos: usize, order: usize, salt: u32) -> u32 {
    let mut h: u32 = 0x811C_9DC5 ^ salt;
    let start = pos.saturating_sub(order);
    for &b in &data[start..pos] {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

/// Bits of the match tables this parameter set builds: `log2` of the slot count.
///
/// The shipped lanes derive it from the counter table (`mem_bits - 2`, capped at 20
/// slots, or 24 with `big_match`), which is why an archive never declares it
/// separately. `METHOD_CM_EXPERIMENT` overrides it outright so a sweep compares
/// 20/22/24/25/26 slots inside one build; those payloads carry the switch byte, so
/// the decoder reproduces the same table without the archive format learning a knob
/// that no shipped method uses.
fn match_bucket_depth(exp3: u16) -> usize {
    match (exp3 & MM_BUCKET != 0, exp3 & MM_BUCKET2 != 0) {
        (true, true) => 0,
        (true, false) => MATCH_BUCKET,
        (false, true) => 2,
        (false, false) => 0,
    }
}

fn match_bits_for(p: &CmParams) -> u32 {
    if p.exp & 0x1000 != 0 {
        return 24;
    }
    if p.exp & 0x800 != 0 {
        return 26;
    }
    if p.exp & 0x400 != 0 {
        return 25;
    }
    if p.exp & 1 != 0 {
        return 22;
    }
    let cap = if p.big_match { 24 } else { 20 };
    (p.mem_bits.saturating_sub(2)).clamp(12, cap)
}

impl CmModel {
    /// Bytes the model's tables hold, summed from the vectors themselves. `model_bytes`
    /// predicts this from the parameters; the two are asserted equal in the tests, which
    /// is what keeps the reader's budget honest as lanes are added.
    pub fn bytes_allocated(&self) -> u64 {
        (self.t.len() * 2
            + self.t_state.len()
            + self.t8.len()
            + self.t_pair.len() * 4
            + self.sm.len() * 2
            + self.w_isse.len() * 4
            + self.ind.len()
            + self.ind16.len() * 2
            + self.t_long.len() * 2
            + self.t_fine.len() * 4
            + self.ind_word.len()
            + self.sm_match.len() * 2
            + self.match_h.len() * 4
            + self.match2_h.len() * 4) as u64
    }

    pub fn new(p: &CmParams) -> Self {
        // One clamp, applied before anything reads `mem_bits`. `size` used to clamp
        // and `match_bits_for` did not, so a caller asking for `mem_bits = 14` got a
        // 2^14-slot counter table and a 2^12-slot match table while the decoder -
        // which rebuilds `mem_bits` from the declared memory, clamped the same way -
        // built 2^16 and 2^14. Different model, same output length, `Ok`.
        let mut clamped = *p;
        clamped.mem_bits = p.mem_bits.clamp(16, MEM_BITS_MAX);
        let p = &clamped;
        // The ceiling is `mem_bits_from_declared_up_to`'s, so a model built by an encoder
        // always matches the model the decoder rebuilds from the payload. Every encoder
        // path gets this, including the ones that write their own header.
        let size = 1usize << p.mem_bits.clamp(16, MEM_BITS_MAX);
        let match_bits = match_bits_for(p);
        let mixer_ctxs = if p.exp & 32 != 0 {
            32768
        } else if p.exp & 2 != 0 {
            2048
        } else {
            512
        };
        // Count-pair counters: V17-V19, or the probe switch.
        let state_mode = p.model.state_counters() || p.exp & 16 != 0;
        // Merged pair slots: V20, or the probe switches (counts + bit 6).
        let pair_mode = p.model.pair_counters() || (state_mode && p.exp & 64 != 0);
        // ISSE switch: keep the probability table as well and let a learned
        // two-input mix per context group choose between the two estimates.
        let isse = !pair_mode && state_mode && p.exp & 32 != 0;
        let sse_buckets = if p.exp & 4 != 0 {
            10
        } else {
            p.model.match_sse_buckets()
        };
        // Probe switch inputs sit past the model's own, so the mixer has to be told
        // how many there are: two for the indirect model, two for the wider sparse
        // family, two for the column pair. `Mixer`'s weight stride follows this.
        let mut n_in = p.model.n_inputs();
        // The switch inputs share one fixed ten-slot window, so each keeps its own
        // offset whatever the others are set to.
        //
        // Bits 4 (indirect), 5 (wider sparse), 7 (column) and 8 (two-byte indirect) use
        // slots 0..7 and bit 14 (indirect word) uses slot 8, so *every* switch that
        // writes into the window has to widen the mixer: bit 14 was missing from this
        // mask, and its input was then read, trained and written at `base + 8` while the
        // mixer's stride still stopped at `base` - a feature that measured nothing.
        if p.exp2 & (0x1f0 | 0x4000) != 0 {
            n_in += 10;
        }
        // The fourth switch word's long-context window sits past both of the above,
        // six fixed slots for the six bits (`exp4`), so a lane that sets any of them
        // widens the stride once. Every bit has its own slot whatever the others are:
        // four shared-table inputs, then the two dedicated slots.
        if p.exp4 & EXP4_MASK != 0 {
            n_in += LONG_WINDOW;
        }
        // The x86 window: four fixed slots past the long-context one, allocated once for
        // whichever of the four bits are set, and *not* charged to the initial weight
        // split - see `Mixer::new_gain`.
        let x86_on = p.exp4 & X86_MASK != 0;
        let mut gain = n_in - if x86_on { X86_WINDOW } else { 0 };
        if x86_on {
            n_in += X86_WINDOW;
        }
        // The probe's initial-gain override ([`CmParams::mix_gain`]), `0` on every shipped
        // lane and every decoder: the split then stays exactly the figure above, so no
        // payload byte can move. Read here rather than in `Mixer` because the shipped value
        // is a property of which windows this lane allocated.
        if p.mix_gain > 0 {
            gain = p.mix_gain as usize;
        }
        // The second-order slot past them (`exp4` bit 15), gated on the window it sits in:
        // a lane that sets bit 15 without one of bits 11-14 has no slot to put it in, and
        // both sides read that as "off".
        //
        // It is **not** reserved against the gain the way the four-slot window is. The
        // window is excluded because three of its four slots are empty on the lane that
        // ships, and reserving them would move the first prediction of every input on a
        // lane that sets no x86 bit at all; this slot is filled whenever the bit is set,
        // so charging it is what an ordinary input costs - and it is what makes the
        // measured -0.014 % the empty-slot control used to read exactly zero
        // (the measurement log section 151.2).
        let x86b_on = x86_on && p.exp4 & X86_SECOND != 0;
        if x86b_on {
            n_in += X86_SECOND_WINDOW;
        }
        // The JSON member-value window sits past every window above it, two fixed slots. It
        // is charged to `gain` like the long-context window and unlike the x86 one: it is a
        // new kind of input, not a fourth opinion on a byte the model already has.
        let json_on = p.json_val;
        let json_base = p.model.n_inputs()
            + if p.exp2 & (0x1f0 | 0x4000) != 0 {
                10
            } else {
                0
            }
            + if p.exp4 & EXP4_MASK != 0 {
                LONG_WINDOW
            } else {
                0
            }
            + if x86_on { X86_WINDOW } else { 0 }
            + if x86b_on { X86_SECOND_WINDOW } else { 0 };
        if json_on {
            n_in += JSON_WINDOW;
        }
        // The dedicated table's layout, and the schedule offset the deeper count shares
        // with `adapt_recip` (the model's own shift plus the probe channel's), resolved
        // once here because the bit loop must not re-derive either.
        let layout = long_layout(p.exp4);
        let rate_off = p.model.sm_rate_off() + ((p.exp3 >> 3) & 3) as i32
            - ((p.exp3 >> 5) & 1) as i32
            - ((p.exp3 >> 6) & 1) as i32;
        Self {
            tb: tables(),
            model: p.model,
            rate: p.rate,
            // The probe channel's rate word: a signed delta on the mixer's shift. Zero
            // for every shipped method byte, so the branch costs one compare per block.
            mixer_lr: mixer_lr_with(p.mixer_lr, p.exp3),
            match_conf: p.match_conf,
            sse_weights: p.sse_weights,
            adaptive: p.adaptive,
            sharp_apm: p.sharp_apm,
            // `t` holds the probability table. It is unused when the counts live in
            // `t_state` without an ISSE mix, when the counts are merged pair slots,
            // or when `t8` replaces it - but the ISSE path *reads* it, so a payload
            // that sets both `exp` bit 5 and `exp2` bit 10 used to index an empty
            // Vec and panic. The predicate is spelled out from the same switches the
            // readers use, not from the negation of the allocation test.
            t: if pair_mode
                || (state_mode && !isse)
                || ((p.exp2 & 0x400 != 0) && !state_mode && !isse)
            {
                Vec::new()
            } else {
                vec![32768; size]
            },
            t8: if p.exp2 & 0x400 != 0 && !pair_mode && !state_mode {
                vec![128u8; size]
            } else {
                Vec::new()
            },
            shift8: if p.exp2 & 0x800 != 0 { 5 } else { 4 },
            t_state: if state_mode && !pair_mode {
                vec![0u8; size]
            } else {
                Vec::new()
            },
            sm: vec![32768u16; SM_GROUPS * 256],
            state_mode,
            isse,
            pair_mode,
            pred: std::array::from_fn(|_| std::cell::Cell::new(1 << 11)),
            sm_v: std::array::from_fn(|_| std::cell::Cell::new(32768)),
            w_isse: vec![1 << 15; SM_GROUPS * 2],
            // p12 = 2048 (even odds), count 0, empty state: the low half holds the
            // probability counter, the high half the counts pair.
            t_pair: if pair_mode {
                vec![1 << 15; size]
            } else {
                Vec::new()
            },
            mask: size - 1,
            probe_idx: [0; MAXINPUTS],
            h: [0; MAXORDERS],
            h_sparse: 0,
            h_stride: 0,
            h_skip: 0,
            record: p.record,
            h_rec1: 0,
            h_rec2: 0,
            h_rec3: 0,
            h_line: [0; 2],
            line_start: 0,
            prev_line_start: 0,
            prev2_line_start: 0,
            ind: if p.exp2 & 0x10 != 0 {
                vec![0u8; 1 << 16]
            } else {
                Vec::new()
            },
            ind_mask: if p.exp2 & 0x10 != 0 { (1 << 16) - 1 } else { 0 },
            ind_pending: [0; 3],
            ind16: if p.exp2 & 0x100 != 0 {
                vec![0u16; 1 << 16]
            } else {
                Vec::new()
            },
            h_ind: [0; 3],
            h_sparse2: [0; 2],
            h_col: [0; 2],
            base_exp: p.model.n_inputs(),
            discount_early: p.exp2 & 0x40 != 0,
            h_extra: [0; 4],
            exp: p.exp,
            n_extra: p.model.sparse_pairs(),
            word_hash: 0,
            word_pair: 0,
            prev_word: 0,
            match_h: vec![u32::MAX; 1 << match_bits],
            match_mask: (1 << match_bits) - 1,
            match_bucket: match_bucket_depth(p.exp3),
            match_bucket_mask: {
                let d = match_bucket_depth(p.exp3);
                if d == 0 {
                    0
                } else {
                    ((1usize << match_bits) / d) - 1
                }
            },
            match_pos: 0,
            match_len: 0,
            match_byte: 0,
            match_ok: false,
            match_continue: p.exp3 & MM_CONTINUE != 0,
            match_min: MM_VERIFY[((p.exp3 & MM_VERIFY_MASK) >> MM_VERIFY_SHIFT) as usize],
            match2_continue: p.exp3 & MM_CONTINUE2 != 0,
            match2_h: vec![u32::MAX; 1 << match_bits],
            match2_mask: (1 << match_bits) - 1,
            match2_pos: 0,
            match2_len: 0,
            match2_byte: 0,
            match2_ok: false,
            bitpos: 0,
            seen: 0,
            prev_byte: 0,
            c0: 1,
            mixer: Mixer::new_gain(mixer_ctxs, n_in, gain),
            ind_word: if p.exp2 & 0x4000 != 0 {
                vec![0u8; 1 << 16]
            } else {
                Vec::new()
            },
            ind_word_pending: 0,
            h_word_ind: 0,
            h_long: [0; 2],
            x86: crate::x86ctx::State::new(),
            json_val: json_on,
            j_id: 0,
            j_pos: 0,
            j_hash: 0,
            h_json: [0; JSON_WINDOW],
            json_base,
            h_x86: [0; 4 + X86_SECOND_WINDOW],
            x86_live: [false; 4 + X86_SECOND_WINDOW],
            x86b_kind: if x86b_on { p.x86b_kind } else { 0 },
            btb: if x86b_on && p.x86b_kind == X86B_BTB {
                vec![0u32; BTB_SLOTS]
            } else {
                Vec::new()
            },
            h_wordpos: 0,
            word_pos: 0,
            h_skipgram: 0,
            // One of the two long-context tables, never both: the layout decides which,
            // so a payload pays for one table and `bytes_allocated` sees one.
            long_fine: layout,
            t_long: if p.exp4 & LONG_DEDICATED != 0 && matches!(layout, 0 | 3) {
                // 0: `(p12 << 4) | count`. 3: a whole 16-bit `p0`, which starts at the
                // same even odds the shipped slot does (`(65535 - 32768) >> 4 = 2047`).
                vec![1 << 15; LONG_SLOTS]
            } else {
                Vec::new()
            },
            t_fine: match layout {
                // Two counter-based halves at even odds: the shipped slot low, the
                // slower schedule high.
                1 => vec![(2048u32 << 16) | (1 << 15); LONG_SLOTS],
                // 12-bit `4096 - p` at even odds and a zero count.
                2 | 4 => vec![1u32 << 11; LONG_SLOTS],
                _ => Vec::new(),
            },
            long_idx: [0; 2],
            exp4: p.exp4,
            sm_match: if p.exp2 & 0x2000 != 0 {
                vec![32768u16; 16 * 2 * 8]
            } else {
                Vec::new()
            },
            sm_match_idx: 0,
            mixer_b: if p.exp2 & 0x1000 != 0 {
                Mixer::new_gain(512, n_in, gain)
            } else {
                Mixer::new(1, 1)
            },
            apm1: Apm::new(
                tables(),
                if p.sharp_apm { 1 << 16 } else { 256 },
                p.apm_rate,
            ),
            // Probe switch 8192 (0x2000): a 4096-context third-stage map keyed on
            // (previous byte's high nibble, c0) instead of c0 alone.
            apm2: Apm::new(
                tables(),
                if p.exp & 8192 != 0 { 4096 } else { 256 },
                p.apm_rate,
            ),
            apm3: Apm::new(tables(), sse_buckets * 256, p.apm_rate),
            apm_mb: Apm::new(
                tables(),
                if p.exp & 256 != 0 { 256 * 256 } else { 1 },
                p.apm_rate,
            ),
            apm_agree: Apm::new(
                tables(),
                if p.exp4 & AGREE_APM != 0 {
                    AGREE_CTXS
                } else {
                    1
                },
                p.apm_rate,
            ),
            exp2: p.exp2,
            adapt_recip: {
                let mut ar = ADAPT_RECIP;
                if rate_off != 0 {
                    for (c, slot) in ar.iter_mut().enumerate() {
                        *slot = ADAPT_RECIP[(c as i32 + rate_off).clamp(0, 15) as usize];
                    }
                }
                ar
            },
            long_rate_off: rate_off,
            // Five inputs: the first mixer's output, the three SSE stages and (when
            // `exp` bit 4 is on) the match-byte stage. 7 match buckets x 16 high
            // nibbles x 8 bit positions, so the layer learns a different combination
            // for "in a long match, mid-byte, prose" than for "no match, first bit".
            mixer2: Mixer::new(MIXER2_CTXS, 5),
            apm4: Apm::new(
                tables(),
                if p.exp2 & 2 != 0 { 8 * 256 } else { 1 },
                p.apm_rate,
            ),
            apm5: Apm::new(
                tables(),
                if p.exp2 & 4 != 0 { 7 * 256 } else { 1 },
                p.apm_rate,
            ),
            mix_hits: if p.exp & LR_CTX != 0 {
                vec![0u8; mixer_ctxs]
            } else {
                Vec::new()
            },
            lr_ctx: p.exp & LR_CTX != 0,
            lr_step: p.lr_warm_step.clamp(1, 3),
            lr_sched: [
                p.lr_warm1.min(255) as u8,
                p.lr_warm2.min(255) as u8,
                p.lr_cool.min(255) as u8,
            ],
        }
    }

    /// Byte-boundary update: new context hashes and match-model lookup.
    fn new_byte(&mut self, data: &[u8], pos: usize) {
        self.seen = pos;
        // Sparse context: bytes at pos-2 and pos-3, skipping the immediate
        // predecessor.
        let mut hs = 0x811C_9DC5u32 ^ 0x5BD1_E995;
        if pos >= 2 {
            hs = (hs ^ data[pos - 2] as u32).wrapping_mul(0x0100_0193);
        }
        if pos >= 3 {
            hs = (hs ^ data[pos - 3] as u32).wrapping_mul(0x0100_0193);
        }
        self.h_sparse = hs;
        // Fixed-stride and skip contexts for record-structured data.
        let mut h8: u32 = 0x811C_9DC5 ^ 0x2F31_5A17;
        if pos >= 8 {
            h8 = (h8 ^ data[pos - 8] as u32).wrapping_mul(0x0100_0193);
        }
        if pos >= 16 {
            h8 = (h8 ^ data[pos - 16] as u32).wrapping_mul(0x0100_0193);
        }
        self.h_stride = h8;
        let mut hk: u32 = 0x811C_9DC5 ^ 0x6B43_9E2D;
        if pos >= 1 {
            hk = (hk ^ data[pos - 1] as u32).wrapping_mul(0x0100_0193);
        }
        if pos >= 4 {
            hk = (hk ^ data[pos - 4] as u32).wrapping_mul(0x0100_0193);
        }
        self.h_skip = hk;
        // Record contexts: what followed the same position one and two records
        // back, and one record back conditioned on the previous byte. The mixing
        // weights decide how much each is worth; the length is the encoder's job.
        if self.model.has_record() && self.record > 0 {
            let s = self.record;
            let mut hr: u32 = 0x3C6E_F372 ^ (s as u32).wrapping_mul(0x9E37_79B1);
            if pos >= s {
                hr = (hr ^ data[pos - s] as u32).wrapping_mul(0x0100_0193);
            }
            self.h_rec1 = hr;

            let mut hr2: u32 = 0x5BD1_E995 ^ (s as u32).wrapping_mul(0xC2B2_AE35);
            if pos >= s {
                hr2 = (hr2 ^ data[pos - s] as u32).wrapping_mul(0x0100_0193);
            }
            if pos >= 2 * s {
                hr2 = (hr2 ^ data[pos - 2 * s] as u32).wrapping_mul(0x0100_0193);
            }
            self.h_rec2 = hr2;

            let mut hr3: u32 = 0x7FEB_352D ^ (s as u32).wrapping_mul(0x85EB_CA6B);
            if pos >= s {
                hr3 = (hr3 ^ data[pos - s] as u32).wrapping_mul(0x0100_0193);
            }
            if pos >= 1 {
                hr3 = (hr3 ^ data[pos - 1] as u32).wrapping_mul(0x0100_0193);
            }
            self.h_rec3 = hr3;
        }
        // Experimental sparse pairs: (1,3), (1,4), (4,8), (2,4).
        const PAIRS: [(usize, usize); 4] = [(1, 3), (1, 4), (4, 8), (2, 4)];
        for (i, &(a, b)) in PAIRS.iter().enumerate() {
            let mut h: u32 = 0x9E37_79B1 ^ ((a as u32) << 8) ^ (b as u32);
            if pos >= a {
                h = (h ^ data[pos - a] as u32).wrapping_mul(0x0100_0193);
            }
            if pos >= b {
                h = (h ^ data[pos - b] as u32).wrapping_mul(0x0100_0193);
            }
            self.h_extra[i] = h;
        }
        // Long contexts (`exp4`). Each hash is computed only when its bit is set, and
        // the two dedicated-table bits share the hash with the shared-table ones.
        if self.exp4 & (LONG_ORDER8 | LONG_DED8) != 0 {
            self.h_long[0] = hash_history(data, pos, 8, 0x51ED_2701);
        }
        if self.exp4 & (LONG_ORDER12 | LONG_DED12) != 0 {
            self.h_long[1] = hash_history(data, pos, 12, 0xC2B2_AE35);
        }
        if self.exp4 & SKIP_248 != 0 {
            // Bytes at distance 2, 4 and 8: the geometric ladder none of the shipped
            // sparse contexts (2,3), (1,4), (8,16), (1,2,4), (2,5) covers.
            let mut hg: u32 = 0x811C_9DC5 ^ 0x4F1B_BCD3;
            for d in [2usize, 4, 8] {
                if pos >= d {
                    hg = (hg ^ data[pos - d] as u32).wrapping_mul(0x0100_0193);
                }
            }
            self.h_skipgram = hg;
        }
        // The x86 sweep (`exp4` bits 11-14): step it with the byte that just ended, then
        // take the four slot hashes for the byte about to be coded. Causality is the whole
        // contract - the role of byte `pos` is a function of bytes `0..pos`, which is what a
        // reader has when it decodes the same byte.
        if self.exp4 & X86_MASK != 0 {
            if pos > 0 {
                self.x86.step(data[pos - 1]);
            }
            // The branch-target cache keeps the last target seen per call site, and a site
            // is identified by the eight bytes in front of its `E8`/`E9` opcode - the
            // fingerprint a real branch predictor gets from the source address's low bits,
            // which this sweep does not have and does not need, because the bytes it reads
            // are the ones the reader has too.
            if self.x86b_kind == X86B_BTB && self.x86.call_done() && pos > 9 {
                let key = call_site_key(data, pos - 5);
                self.btb[key & (BTB_SLOTS - 1)] = self.x86.prev_target();
            }
            let prev = if pos > 0 { data[pos - 1] } else { 0 };
            let role = self.x86.role() as u32;
            let col = self.x86.column() as u32;
            let pfx = self.x86.prefixes() as u32;
            let op = self.x86.op() as u32;
            // (a) role / column / prefixes / opcode, against the previous byte.
            self.h_x86[0] = ((0x9E37_79B1 ^ role ^ (col << 3) ^ (pfx << 6) ^ (op << 8))
                .wrapping_mul(0x0100_0193))
                ^ (prev as u32).wrapping_mul(0x2545_F491);
            self.x86_live[0] = true;
            // (b) the call-operand column: only live inside a site's four bytes, because
            // outside them the context says nothing a constant would not.
            let cc = self.x86.call_col();
            self.x86_live[1] = cc < 4;
            if self.x86_live[1] {
                self.h_x86[1] = ((0x51ED_2701
                    ^ (cc as u32)
                    ^ ((self.x86.prev_target_col(cc) as u32) << 3)
                    ^ ((self.x86.prev_target_col(cc + 1) as u32) << 11))
                    .wrapping_mul(0x0100_0193))
                    ^ (prev as u32).wrapping_mul(0x85EB_CA6B);
            }
            // (c) the region class, crossed with the previous byte and nothing else.
            //
            // It carried `role` in its first draft, which made it a role context with the
            // region folded in - and it measured -1.78 % on the same slices as (a), i.e.
            // most of (a)'s gain arriving through a context documented as something else.
            // A context has to be priced as the thing its name says, so the role came out:
            // what is left is the section-boundary signal and the order-1 byte around it.
            self.h_x86[2] = (0x2545_F491
                ^ ((self.x86.region() as u32) << 1)
                ^ ((self.x86.bad_score() as u32) << 5)
                ^ ((prev as u32) << 13))
                .wrapping_mul(0x0100_0193);
            self.x86_live[2] = true;
            // (d) the byte at the same offset in the previous instruction - live only once
            // there is a previous instruction, and only when it is behind us.
            let pl = self.x86.prev_len() as usize;
            self.x86_live[3] = pl > 0 && pos >= pl;
            if self.x86_live[3] {
                let aligned = data[pos - pl] as u32;
                self.h_x86[3] =
                    ((0x4F1B_BCD3 ^ (aligned << 3) ^ (role << 11) ^ ((pl as u32) << 14))
                        .wrapping_mul(0x0100_0193))
                        ^ (prev as u32).wrapping_mul(0x3C6E_F372);
            }
            // Slot 4, the second-order context (`exp4` bit 15). One slot and a handful
            // of candidates, priced one at a time: whichever the id names is the one this
            // build computes, so a lane that names none codes a zero input and trains
            // nothing.
            self.x86_live[4] = false;
            if self.x86b_kind != 0 {
                let first = (self.x86.role() == crate::x86ctx::ROLE_START) as u32;
                let bigram = x86b_bigram(
                    self.x86.prev_op() as u32,
                    self.x86.prev_op2() as u32,
                    first,
                    role,
                    col,
                    op,
                );
                let os = self.x86.opsize() as u32;
                let oc = self.x86.op_class() as u32;
                let opsize = x86b_opsize(os, role, col, op, oc);
                let fs = self.x86.field_sign() as u32;
                let kindf = match self.x86.role() {
                    crate::x86ctx::ROLE_DISP => 1u32,
                    crate::x86ctx::ROLE_IMM => 2,
                    crate::x86ctx::ROLE_MODRM => 3,
                    crate::x86ctx::ROLE_SIB => 4,
                    _ => 0,
                };
                let field = x86b_field(fs, kindf, col, oc);
                match self.x86b_kind {
                    // (e) the opcode **bigram**: the previous instruction's opcode, as the
                    // context for this byte. Available on an instruction's *first* byte,
                    // which is the byte an opcode has to be predicted at.
                    X86B_OPCODE_BIGRAM => {
                        self.h_x86[4] = bigram;
                        self.x86_live[4] = true;
                    }
                    // (f) the **operand size** the prefixes imply, crossed with the field.
                    // `REX.W` and `0x66` decide whether a field is four bytes or eight
                    // before its first byte arrives, and nothing on the lane can see them:
                    // `prefixes()` is a count and orders 1-6 are the bytes themselves.
                    X86B_OPSIZE => {
                        self.h_x86[4] = opsize;
                        self.x86_live[4] = true;
                    }
                    // (g) the **field shape**: which field this is, how far into it, and
                    // whether the bytes so far are a sign extension - which is how an
                    // address `BCJ` normalised and a constant `imm32` tell each other apart
                    // once the displacement no longer looks like a relative offset.
                    X86B_FIELD => {
                        self.h_x86[4] = field;
                        self.x86_live[4] = self.x86.in_operand_field();
                    }
                    // (h) the **branch-target cache**: the last target seen at a call site
                    // with this fingerprint, read back column by column. The shipped
                    // call-column context compares the operand with the target of the
                    // *previous* site wherever it is; this one compares it with the target
                    // of the *same* site the last time it was seen.
                    X86B_BTB => {
                        let cc = self.x86.call_col();
                        if cc < 4 && pos > 5 {
                            let key = call_site_key(data, pos - 1 - cc as usize);
                            let t = self.btb[key & (BTB_SLOTS - 1)];
                            self.x86_live[4] = t != 0;
                            if self.x86_live[4] {
                                let b = (t >> (8 * cc)) & 0xFF;
                                self.h_x86[4] = x86b_btb(cc as u32, b, op, t >> 30);
                            }
                        }
                    }
                    // The same slot with two of the three carried at once, because the
                    // word has one bit and not three: a hash of two contexts is still one
                    // mixer input, and whether it reads better than its better half is a
                    // measurement, not an argument.
                    X86B_OPSIZE_BIGRAM => {
                        self.h_x86[4] = x86b_mix2(opsize, bigram);
                        self.x86_live[4] = true;
                    }
                    X86B_OPSIZE_FIELD => {
                        self.h_x86[4] = x86b_mix2(opsize, field);
                        self.x86_live[4] = self.x86.in_operand_field();
                    }
                    X86B_ALL_THREE => {
                        self.h_x86[4] = x86b_mix3(opsize, bigram, field);
                        self.x86_live[4] = self.x86.in_operand_field();
                    }
                    _ => {}
                }
            }
        }
        for (i, &order) in self.model.orders().iter().enumerate() {
            self.h[i] = hash_history(data, pos, order, 0x9E37_79B1u32.wrapping_mul(i as u32 + 1));
        }
        // Advance the word state with the byte that just ended (if any).
        if pos > 0 {
            let b = data[pos - 1];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.word_hash = self
                    .word_hash
                    .wrapping_mul(0x0100_0193)
                    .wrapping_add(b.to_ascii_lowercase() as u32 + 1);
                // How far into the run the model is (`exp4` bit 2 keeps it):
                // clipped at 31, because a prefix model wants "a word of about
                // this shape" and the 32nd byte of a run is not more of it.
                self.word_pos = (self.word_pos + 1).min(31);
            } else if self.word_hash != 0 {
                self.prev_word = self.word_hash;
                self.word_hash = 0;
                self.word_pos = 0;
            }
            // Outside a word, keep the context distinct from the order-0 model
            // (which also keys on c0 alone).
            if self.word_hash == 0 {
                self.word_hash = 0x9E37_0001;
            }
        }
        self.word_pair = self
            .word_hash
            .wrapping_mul(0x9E37_79B1)
            .wrapping_add(self.prev_word.rotate_left(11));
        if self.exp4 & WORD_POS != 0 {
            // The run and how far into it: `spe`+3 and `spe`+9 are different
            // contexts, which is exactly what the two shipped word contexts cannot
            // say (they key on the run alone and on the run plus the previous word).
            self.h_wordpos = self
                .word_hash
                .wrapping_mul(0x2545_F491)
                .wrapping_add(self.word_pos.wrapping_mul(0x85EB_CA6B) + 1);
        }
        if self.json_val {
            // The member-value window (`json_val`). A byte at or above `0x80` is a member
            // id - every structural byte of JSON is ASCII - so it opens a new member: the id
            // is remembered and the value's own position and prefix restart there.
            // Everything else advances the position and folds itself into the prefix, so the
            // second slot says *which value* is being read and the first says how far in.
            if pos > 0 {
                let b = data[pos - 1];
                if b >= 0x80 {
                    self.j_id = b as u32;
                    self.j_pos = 0;
                    self.j_hash = 0x9E37_79B1 ^ (b as u32).wrapping_mul(0x85EB_CA6B);
                } else {
                    // Clipped at 63: a value forty bytes long and one a hundred long want
                    // the same context near their end, and the clip keeps the position
                    // inside one byte's worth of hash.
                    self.j_pos = (self.j_pos + 1).min(63);
                    self.j_hash = (self.j_hash ^ b as u32).wrapping_mul(0x0100_0193);
                }
            }
            self.h_json[0] = (0x2545_F491 ^ self.j_id.wrapping_mul(0x9E37_79B1))
                .wrapping_add(self.j_pos.wrapping_mul(0x85EB_CA6B));
            self.h_json[1] =
                (0x4F1B_BCD3 ^ self.j_id.wrapping_mul(0x3C6E_F372)).wrapping_add(self.j_hash);
        }
        if self.exp2 & 0x4000 != 0 {
            // The slot recorded under the *previous* byte's word gets the byte that
            // followed it, then the current word's slot is looked up.
            if pos > 0 {
                let b = data[pos - 1];
                self.ind_word[self.ind_word_pending] = b;
            }
            let slot = (self.word_hash as usize) & (self.ind_word.len() - 1);
            self.h_word_ind = self
                .word_hash
                .wrapping_mul(0x2545_F491)
                .wrapping_add((self.ind_word[slot] as u32).wrapping_mul(0x9E37_79B1) + 1);
            self.ind_word_pending = slot;
        }
        self.c0 = 1;
        self.bitpos = 0;
        self.prev_byte = if pos > 0 { data[pos - 1] } else { 0 };
        // The two match candidates, at a byte boundary.
        //
        // The shipped policy re-derives each candidate from its hash *every* byte and
        // never carries one forward, so the pointer it follows is always the most recent
        // occurrence of the last `order` bytes. On repeat-heavy data that is a near
        // neighbour that is right for the length of one short 6-gram and then wrong,
        // while the long repeat that is still running sits further back in the same slot
        // and is never visited: `match_len` therefore reads 6..10 in the middle of a
        // 2 KiB repeat, and the mixer - whose whole job is to learn how much a match of
        // a given length is worth - is told there is nothing to trust.
        //
        // With `MM_CONTINUE` the pointer is kept: the byte that just finished was the
        // one it predicted, so it advances by one and the candidate is *not* re-derived.
        // A wrong prediction kills the candidate and the same call falls through to a
        // fresh lookup, so the model is dead for exactly the byte that killed it, never
        // longer (which is the recovery the hash-per-byte policy was buying in the first
        // place, at the price of never keeping a long match).
        let (prev_ok, prev_byte) = (self.match_ok, self.match_byte);
        let (prev2_ok, prev2_byte) = (self.match2_ok, self.match2_byte);
        self.match_ok = false;
        self.match2_ok = false;
        if self.match2_continue && prev2_ok && pos > 0 && data[pos - 1] == prev2_byte {
            self.match2_pos += 1;
            self.match2_len = (self.match2_len + 1).min(1 << 16);
            self.match2_ok = true;
            self.match2_byte = data[self.match2_pos];
        }
        if self.model.has_match2() && !self.match2_ok && pos >= MATCH2_ORDER {
            let mut mh: u32 = 0x811C_9DC5 ^ 0x1234_5677;
            for &b in &data[pos - MATCH2_ORDER..pos] {
                mh = (mh ^ b as u32).wrapping_mul(0x0100_0193);
            }
            let slot = (mh as usize) & self.match2_mask;
            let cand = self.match2_h[slot] as usize;
            self.match2_h[slot] = pos as u32;
            if cand != u32::MAX as usize && cand < pos {
                let mut l = 0usize;
                while l < 255 && l < cand && l < pos && data[cand - l - 1] == data[pos - l - 1] {
                    l += 1;
                }
                if l >= MATCH2_ORDER {
                    self.match2_len = l;
                    self.match2_byte = data[cand];
                    self.match2_ok = true;
                    self.match2_pos = cand;
                }
            }
        }
        if self.match_continue && prev_ok && pos > 0 && data[pos - 1] == prev_byte {
            self.match_pos += 1;
            self.match_len = (self.match_len + 1).min(1 << 16);
            self.match_ok = true;
            self.match_byte = data[self.match_pos];
        }
        if !self.match_ok && pos >= 6 {
            let mut mh: u32 = 0x811C_9DC5;
            for &b in &data[pos - 6..pos] {
                mh = (mh ^ b as u32).wrapping_mul(0x0100_0193);
            }
            if self.match_bucket != 0 {
                // The same table, read as buckets of `self.match_bucket`: every candidate
                // the bucket still holds is verified and the longest one wins. Both sides
                // run this identical loop over identical state, so the choice is part of
                // the payload's meaning, not a heuristic the decoder has to guess.
                let base = (((mh as usize) >> 2) & self.match_bucket_mask) * self.match_bucket;
                let mut best_cand = u32::MAX as usize;
                let mut best_len = 0usize;
                for k in 0..self.match_bucket {
                    let cand = self.match_h[base + k] as usize;
                    if cand == u32::MAX as usize || cand >= pos {
                        continue;
                    }
                    let mut l = 0usize;
                    while l < 255 && l < cand && l < pos && data[cand - l - 1] == data[pos - l - 1]
                    {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_cand = cand;
                    }
                }
                // Round-robin replacement keyed on the position, so no per-bucket counter
                // has to be allocated - or agreed on by a decoder.
                self.match_h[base + (pos & (self.match_bucket - 1))] = pos as u32;
                if best_cand != u32::MAX as usize && best_len >= self.match_min {
                    self.match_pos = best_cand;
                    self.match_len = best_len;
                    self.match_byte = data[best_cand];
                    self.match_ok = true;
                }
            } else {
                let slot = (mh as usize) & self.match_mask;
                let cand = self.match_h[slot] as usize;
                self.match_h[slot] = pos as u32;
                if cand != u32::MAX as usize && cand < pos {
                    let mut l = 0usize;
                    while l < 255 && l < cand && l < pos && data[cand - l - 1] == data[pos - l - 1]
                    {
                        l += 1;
                    }
                    if l >= self.match_min {
                        self.match_pos = cand;
                        self.match_len = l;
                        self.match_byte = data[cand];
                        self.match_ok = true;
                    }
                }
            }
        }
        if self.model.has_line() {
            // A line boundary is the byte just coded, so the tracker is always one byte
            // behind and both sides derive the same lines from the same bytes.
            if pos > 0 && data[pos - 1] == b'\n' {
                // Three starts, not two: the column model of `exp2` bit 7 reads the
                // line *two* back, and before an earlier sweep only the fallback path below
                // maintained that third field - so on a line model (V23/V29) the
                // two-line column context was `data[col]`, a fixed byte near the start
                // of the block, in every position of the block. No shipped method byte
                // sets bit 7, so no archive moved when this became correct; the one
                // byte that can carry it is the probe channel (41), whose parameters
                // travel in its own payload.
                self.prev2_line_start = self.prev_line_start;
                self.prev_line_start = self.line_start;
                self.line_start = pos;
            }
            let col = pos - self.line_start;
            let same = self.prev_line_start + col;
            let b0 = if same < pos { data[same] } else { 0 };
            let b1 = if same + 1 < pos { data[same + 1] } else { 0 };
            // The column is folded to 8 bits: past 256 columns a line is no longer
            // tabular and the exact column would only add noise.
            let mut h = (col as u32 & 0xff).wrapping_mul(0x9E37_79B1);
            h = (h ^ (b0 as u32 + 1)).wrapping_mul(0x0100_0193);
            self.h_line[0] = h;
            let mut h2 = (col as u32 & 0xff).wrapping_mul(0x2545_F491);
            h2 = (h2 ^ (b0 as u32 + 1)).wrapping_mul(0x0100_0193);
            h2 = (h2 ^ (b1 as u32 + 1)).wrapping_mul(0x0100_0193);
            self.h_line[1] = h2;
        }
        // Indirect model (`exp2` bit 4): close the loop for the byte just coded - each
        // slot remembers which byte followed the context that was live before it -
        // then look up the two contexts for this byte.
        if self.exp2 & 0x10 != 0 {
            if pos > 0 {
                let b = data[pos - 1];
                self.ind[self.ind_pending[0]] = b;
                self.ind[self.ind_pending[1]] = b;
            }
            let h2 = hash_history(data, pos, 2, 0x1655_1E1D);
            let h4 = hash_history(data, pos, 4, 0x68E3_1B4F);
            self.ind_pending[0] = (h2 as usize) & self.ind_mask;
            self.ind_pending[1] = (h4 as usize) & self.ind_mask;
            let b0 = self.ind[self.ind_pending[0]] as u32;
            let b1 = self.ind[self.ind_pending[1]] as u32;
            self.h_ind[0] = h2
                .wrapping_mul(0x9E37_79B1)
                .wrapping_add(b0.wrapping_mul(0x85EB_CA6B) + 1);
            self.h_ind[1] = h4
                .wrapping_mul(0x2545_F491)
                .wrapping_add(b1.wrapping_mul(0x27D4_EB2F) + 1);
        }
        if self.exp2 & 0x100 != 0 {
            if pos > 0 {
                let b = data[pos - 1] as u16;
                let slot = self.ind_pending[2];
                self.ind16[slot] = (self.ind16[slot] << 8) | b;
            }
            let h2 = hash_history(data, pos, 2, 0x68E3_1B4F);
            let idx = (h2 as usize) & self.ind_mask;
            self.ind_pending[2] = idx;
            let hist = self.ind16[idx] as u32;
            self.h_ind[2] = h2
                .wrapping_mul(0x27D4_EB2F)
                .wrapping_add(hist.wrapping_mul(0x1655_1E1D) + 1);
        }
        // Two more sparse contexts (`exp2` bit 5): the (1,2,4) triple and the (2,5)
        // pair. Below the record model they cost one lookup each and nothing else.
        if self.exp2 & 0x20 != 0 {
            let mut a: u32 = 0x811C_9DC5 ^ 0x4C9F_1D33;
            for d in [1usize, 2, 4] {
                if pos >= d {
                    a = (a ^ data[pos - d] as u32).wrapping_mul(0x0100_0193);
                }
            }
            self.h_sparse2[0] = a;
            let mut b: u32 = 0x811C_9DC5 ^ 0x1B87_35A9;
            for d in [2usize, 5] {
                if pos >= d {
                    b = (b ^ data[pos - d] as u32).wrapping_mul(0x0100_0193);
                }
            }
            self.h_sparse2[1] = b;
        }
        // Column model (`exp2` bit 7): the byte in the same column one line back and
        // one two lines back, so a table whose rows repeat gets a context per column
        // even when the order-N contexts all disagree.
        if self.exp2 & 0x80 != 0 {
            if !self.model.has_line() && pos > 0 && data[pos - 1] == 10u8 {
                self.prev2_line_start = self.prev_line_start;
                self.prev_line_start = self.line_start;
                self.line_start = pos;
            }
            let col = pos - self.line_start;
            let c1 = self.prev_line_start + col;
            let c2 = self.prev2_line_start + col;
            let b0 = if c1 < self.line_start && c1 < pos {
                data[c1]
            } else {
                0
            };
            let b1 = if c2 < self.prev_line_start && c2 < pos {
                data[c2]
            } else {
                0
            };
            let mut h = (col as u32 & 0xff).wrapping_mul(0x9E37_79B1);
            h = (h ^ (b0 as u32 + 1)).wrapping_mul(0x0100_0193);
            self.h_col[0] = h;
            let mut h2 = (col as u32 & 0xff).wrapping_mul(0x2545_F491);
            h2 = (h2 ^ (b0 as u32 + 1)).wrapping_mul(0x0100_0193);
            h2 = (h2 ^ (b1 as u32 + 1)).wrapping_mul(0x0100_0193);
            self.h_col[1] = h2;
        }
    }

    /// Bit predicted by the match model for the current bit position, if the
    /// partial byte still agrees with the matched history.
    #[inline]
    fn match_prediction(&self) -> Option<u32> {
        Self::pred_bit(self.match_ok, self.match_byte, self.bitpos, self.c0)
    }

    fn match2_prediction(&self) -> Option<u32> {
        Self::pred_bit(self.match2_ok, self.match2_byte, self.bitpos, self.c0)
    }

    /// The bit the model's expected byte predicts, or `None` once the bits seen so
    /// far in this byte disagree with it.
    fn pred_bit(ok: bool, byte: u8, bitpos: u32, c0: u32) -> Option<u32> {
        if !ok {
            return None;
        }
        let k = bitpos;
        let expected_prefix = (byte as u32) >> (8 - k);
        let actual_prefix = if k == 0 { 0 } else { c0 & ((1 << k) - 1) };
        if expected_prefix != actual_prefix {
            return None;
        }
        Some(((byte as u32) >> (7 - k)) & 1)
    }

    /// The counter slots `feed` will read at `c0`, in `out`; returns how many there are.
    ///
    /// One entry per live context group, computed with the same [`slot_idx`] and the same
    /// salts `feed` uses, so a caller can ask for the lines before the bit that reads them
    /// exists.
    ///
    /// Every group that probes the counter table is here, including the probe channel's
    /// own: the *indirect* pair (`exp2` bit 4), the wider sparse pair (bit 5), the column
    /// pair (bit 7), the two-byte indirect input (bit 8) and the indirect word (bit 14)
    /// all hash `c0` into the same table as the orders, so a model that turns them on
    /// gets them prefetched too and one that leaves them off pays nothing for them.
    ///
    /// What is *not* here is the per-bit work that does not touch that table, and the
    /// sizes say why it is not worth a hint: the learned match confidence is 512 B, the
    /// per-group StateMap 16 KiB and `apm2`/`apm3` 17/101 KiB (all L1/L2), while
    /// `mixer.w` is 30 KiB at the 512-context selector and 1.9 MB at the 32768-context
    /// one, and `apm1` is 4.3 MB under `sharp_apm` - those two are the only remaining
    /// candidates, and the ablation prices the whole SSE chain (three `pp` plus three
    /// updates) at ~5 % of the loop, so there is at most that much left in them.
    ///
    /// The match model's `match_h`/`match2_h` are **not** small: they are 4 MiB at the
    /// shipped 2^20 slots and 64 MiB each under `big_match`. They are read once per
    /// *byte*, not per bit (in `new_byte`), so they cost one miss per eight coded bits
    /// rather than fifteen - the prefetch that pays for the counter table would buy at
    /// most an eighth of that here, and the comment that used to call them L1-sized was
    /// wrong.
    fn next_slots(&self, c0: u32, out: &mut [usize; MAXINPUTS]) -> usize {
        let mask = self.mask;
        let mut n = 0usize;
        let mut push = |idx: usize, n: &mut usize| {
            out[*n] = idx;
            *n += 1;
        };
        for i in 0..self.model.orders().len() {
            push(slot_idx(self.h[i], c0, SALT_ORDER, mask), &mut n);
        }
        push(slot_idx(self.word_hash, c0, SALT_WORD, mask), &mut n);
        push(slot_idx(self.word_pair, c0, SALT_WORD, mask), &mut n);
        // Order-0 is keyed on `c0` alone, i.e. hash 0.
        push(slot_idx(0, c0, SALT_ORDER0, mask), &mut n);
        if self.model.has_sparse() {
            push(slot_idx(self.h_sparse, c0, SALT_SPARSE, mask), &mut n);
        }
        if self.model.has_stride() {
            push(slot_idx(self.h_stride, c0, SALT_ORDER, mask), &mut n);
            push(slot_idx(self.h_skip, c0, SALT_WORD, mask), &mut n);
            if self.model.has_line() {
                for k in 0..2 {
                    push(slot_idx(self.h_line[k], c0, SALT_LINE, mask), &mut n);
                }
            }
            for k in 0..self.n_extra {
                push(slot_idx(self.h_extra[k], c0, SALT_LINE, mask), &mut n);
            }
            if self.model.has_record() && self.record > 0 {
                for h in [self.h_rec1, self.h_rec2, self.h_rec3] {
                    push(slot_idx(h, c0, SALT_ORDER0, mask), &mut n);
                }
            }
        }
        if self.exp2 & 0x10 != 0 {
            for k in 0..2 {
                push(slot_idx(self.h_ind[k], c0, SALT_IND, mask), &mut n);
            }
        }
        if self.exp2 & 0x20 != 0 {
            for k in 0..2 {
                push(slot_idx(self.h_sparse2[k], c0, SALT_SPARSE2, mask), &mut n);
            }
        }
        if self.exp2 & 0x80 != 0 {
            for k in 0..2 {
                push(slot_idx(self.h_col[k], c0, SALT_COL, mask), &mut n);
            }
        }
        if self.exp2 & 0x100 != 0 {
            push(slot_idx(self.h_ind[2], c0, SALT_IND2, mask), &mut n);
        }
        if self.exp2 & 0x4000 != 0 {
            push(slot_idx(self.h_word_ind, c0, SALT_WORD_IND, mask), &mut n);
        }
        // The long-context word's four shared-table inputs (`exp4`). The two
        // dedicated-table ones are not here: they hash into `t_long`, and a prefetch of
        // the same index in the counter table would be a line nothing reads.
        if self.exp4 & LONG_SHARED != 0 {
            for (bit, h, mul) in [
                (LONG_ORDER8, self.h_long[0], 0x51ED_2701u32),
                (LONG_ORDER12, self.h_long[1], 0x51ED_2701),
                (WORD_POS, self.h_wordpos, 0xC2B2_AE35),
                (SKIP_248, self.h_skipgram, 0x4F1B_BCD3),
            ]
            .into_iter()
            {
                if self.exp4 & bit != 0 {
                    push((h ^ c0.wrapping_mul(mul)) as usize & mask, &mut n);
                }
            }
        }
        // The x86 window's four slots, in bit order.
        if self.exp4 & X86_MASK != 0 {
            for k in 0..X86_WINDOW + X86_SECOND_WINDOW {
                if self.exp4 & (X86_ROLE << k) != 0 && self.x86_live[k] {
                    push(
                        (self.h_x86[k] ^ c0.wrapping_mul(0x6B43_9E2D)) as usize & mask,
                        &mut n,
                    );
                }
            }
        }
        // The JSON member-value window, past all of them.
        if self.json_val {
            for k in 0..JSON_WINDOW {
                push(
                    (self.h_json[k] ^ c0.wrapping_mul(0x7FEB_352D)) as usize & mask,
                    &mut n,
                );
            }
        }
        n
    }

    /// Ask for the counter slots of the bit that follows `c0`'s bit. See [`prefetch`].
    ///
    /// Only the two slot layouts the ratio lanes use are prefetched; the state, ISSE and
    /// eight-bit layouts keep exactly the code they had, because the mode is a property of
    /// the model and a wrong guess would only cost a wasted line.
    #[inline]
    fn prefetch_next(&self, c0: u32) {
        if ablate::on(ablate::NOPF) {
            return;
        }
        let ctr = self.ctr();
        if ctr == Ctr::Other {
            return;
        }
        let mut out = [0usize; MAXINPUTS];
        let n = self.next_slots(c0, &mut out);
        match ctr {
            Ctr::Pair => {
                for &i in &out[..n] {
                    prefetch((&self.t_pair[i]) as *const u32 as *const u8);
                }
            }
            Ctr::Tab => {
                for &i in &out[..n] {
                    prefetch((&self.t[i]) as *const u16 as *const u8);
                }
            }
            Ctr::Other => {}
        }
    }

    /// `P(bit == 1)` in 1/4096 units for the current bit.
    ///
    /// The mixer reads these inputs when the bit is known, so they live in
    /// `mixer.inputs`. Writing them there directly rather than into a local array and
    /// copying it in saves a 100-byte copy per coded *bit* - 27 GB on a 32 MiB block at
    /// 8 bits per byte. Slots a model does not use are never written and stay zero from
    /// `Mixer::new`; the slots that are only sometimes live (match2, records) are zeroed
    /// explicitly, because a stale value there would change the prediction.
    /// Write every live mixer input (`self.mixer.inputs`) for the current bit,
    /// reading the counter slots through `R`.
    ///
    /// This is `predict`'s input loop moved out, so the counter-table choice becomes a
    /// property of the monomorphised function instead of a branch per input. The
    /// statements, their order and the slot indices are unchanged. Returns the match
    /// model's live prediction, which the caller needs again for the mixer selector
    /// and the SSE keys.
    /// The modes that are neither the pair slot nor the plain table keep the old
    /// `p0`/`bump` chain and stay out of line, so resolving the two hot arms does not
    /// triple the bit loop's code.
    #[inline(never)]
    fn feed_generic(&mut self, c0: u32, nord: usize) -> Option<u32> {
        self.feed::<GenericRead>(c0, nord)
    }

    #[inline]
    fn feed<R: SlotRead>(&mut self, c0: u32, nord: usize) -> Option<u32> {
        let idx_order0 = nord + NWORD;
        let idx_match = nord + NWORD + 1;
        let idx_bias = nord + NWORD + 2;
        let idx_sparse = nord + NWORD + 3;
        let idx_match2 = nord + NWORD + 4;
        let idx_stride = nord + NWORD + 5;
        let idx_skip = nord + NWORD + 6;
        for i in 0..nord {
            let idx = ((self.h[i] ^ c0.wrapping_mul(0x9E37_79B1)) as usize) & self.mask;
            self.probe_idx[i] = idx;
            let v = self.tb.stretch(R::read(self, idx, i));
            self.mixer.inputs[i] = v;
        }
        let words = [self.word_hash, self.word_pair];
        for (k, h) in words.iter().enumerate() {
            let idx = ((*h ^ c0.wrapping_mul(0x85EB_CA6B)) as usize) & self.mask;
            self.probe_idx[nord + k] = idx;
            let v = self.tb.stretch(R::read(self, idx, nord + k));
            self.mixer.inputs[nord + k] = v;
        }
        let idx0 = (c0.wrapping_mul(0x2545_F491) as usize) & self.mask;
        self.probe_idx[nord + 2] = idx0;
        let v0 = self.tb.stretch(R::read(self, idx0, nord + 2));
        self.mixer.inputs[idx_order0] = v0;
        if self.model.has_sparse() {
            let idxs = ((self.h_sparse ^ c0.wrapping_mul(0xC2B2_AE35)) as usize) & self.mask;
            self.probe_idx[nord + 3] = idxs;
            let v = self.tb.stretch(R::read(self, idxs, nord + 3));
            self.mixer.inputs[idx_sparse] = v;
        } else {
            self.mixer.inputs[idx_sparse] = 0;
        }
        if self.model.has_stride() {
            let i1 = (self.h_stride ^ c0.wrapping_mul(0x9E37_79B1)) as usize & self.mask;
            self.probe_idx[nord + 4] = i1;
            let v1 = self.tb.stretch(R::read(self, i1, nord + 4));
            self.mixer.inputs[idx_stride] = v1;
            let i2 = (self.h_skip ^ c0.wrapping_mul(0x85EB_CA6B)) as usize & self.mask;
            self.probe_idx[nord + 5] = i2;
            let v2 = self.tb.stretch(R::read(self, i2, nord + 5));
            self.mixer.inputs[idx_skip] = v2;
            if self.model.has_line() {
                // V23 has no wider sparse family, so the two slots after the skip context
                // are free and the mixer stays sized for the model.
                for k in 0..2 {
                    let i = (self.h_line[k] ^ c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask;
                    let v = self.tb.stretch(R::read(self, i, nord + 7 + k));
                    self.mixer.inputs[idx_skip + 1 + k] = v;
                }
            }
            for k in 0..self.n_extra {
                let idx = idx_skip + 1 + k;
                let h = self.h_extra[k];
                let i = (h ^ c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask;
                let v = self.tb.stretch(R::read(self, i, nord + 6 + k));
                self.mixer.inputs[idx] = v;
            }
            if self.model.has_record() {
                let base = idx_skip + 5;
                if self.record > 0 {
                    for (k, h) in [self.h_rec1, self.h_rec2, self.h_rec3]
                        .into_iter()
                        .enumerate()
                    {
                        let i = (h ^ c0.wrapping_mul(0x2545_F491)) as usize & self.mask;
                        let v = self.tb.stretch(R::read(self, i, nord + 10 + k));
                        self.mixer.inputs[base + k] = v;
                    }
                } else {
                    // Cleared every bit, not once per byte: a branch that tests the three
                    // slots first measured slower than the three stores it saves.
                    for k in 0..3 {
                        self.mixer.inputs[base + k] = 0;
                    }
                }
            }
        }
        // Probe switch inputs (`exp2` bits 4, 5, 7) sit past the model's own, so
        // a model with a switch off has exactly the input vector it had before.
        let base = self.base_exp;
        if self.exp2 & 0x10 != 0 {
            for k in 0..2 {
                let i = (self.h_ind[k] ^ c0.wrapping_mul(0x1655_1E1D)) as usize & self.mask;
                let v = self.tb.stretch(R::read(self, i, base + k));
                self.mixer.inputs[base + k] = v;
            }
        }
        if self.exp2 & 0x20 != 0 {
            for k in 0..2 {
                let i = (self.h_sparse2[k] ^ c0.wrapping_mul(0x6B43_9E2D)) as usize & self.mask;
                let v = self.tb.stretch(R::read(self, i, base + 2 + k));
                self.mixer.inputs[base + 2 + k] = v;
            }
        }
        if self.exp2 & 0x80 != 0 {
            for k in 0..2 {
                let i = (self.h_col[k] ^ c0.wrapping_mul(0x3C6E_F372)) as usize & self.mask;
                let v = self.tb.stretch(R::read(self, i, base + 4 + k));
                self.mixer.inputs[base + 4 + k] = v;
            }
        }
        if self.exp2 & 0x100 != 0 {
            let i = (self.h_ind[2] ^ c0.wrapping_mul(0x5BD1_E995)) as usize & self.mask;
            let v = self.tb.stretch(R::read(self, i, base + 6));
            self.mixer.inputs[base + 6] = v;
        }
        if self.exp2 & 0x4000 != 0 {
            let i = (self.h_word_ind ^ c0.wrapping_mul(0x4C9F_1D33)) as usize & self.mask;
            let v = self.tb.stretch(R::read(self, i, base + 8));
            self.mixer.inputs[base + 8] = v;
        }
        // The long-context window (`exp4`): four inputs through the model's own counter
        // table, then two through the dedicated 2^22-slot one, each at a fixed slot so
        // a sweep compares like with like whatever bits it sets.
        if self.exp4 != 0 {
            let base4 = base
                + if self.exp2 & (0x1f0 | 0x4000) != 0 {
                    10
                } else {
                    0
                };
            if self.exp4 & LONG_ORDER8 != 0 {
                let i = (self.h_long[0] ^ c0.wrapping_mul(0x51ED_2701)) as usize & self.mask;
                let v = self.tb.stretch(R::read(self, i, base4 & (SM_GROUPS - 1)));
                self.mixer.inputs[base4] = v;
            }
            if self.exp4 & LONG_ORDER12 != 0 {
                let i = (self.h_long[1] ^ c0.wrapping_mul(0x51ED_2701)) as usize & self.mask;
                let v = self
                    .tb
                    .stretch(R::read(self, i, (base4 + 1) & (SM_GROUPS - 1)));
                self.mixer.inputs[base4 + 1] = v;
            }
            if self.exp4 & WORD_POS != 0 {
                let i = (self.h_wordpos ^ c0.wrapping_mul(0xC2B2_AE35)) as usize & self.mask;
                let v = self
                    .tb
                    .stretch(R::read(self, i, (base4 + 2) & (SM_GROUPS - 1)));
                self.mixer.inputs[base4 + 2] = v;
            }
            if self.exp4 & SKIP_248 != 0 {
                let i = (self.h_skipgram ^ c0.wrapping_mul(0x4F1B_BCD3)) as usize & self.mask;
                let v = self
                    .tb
                    .stretch(R::read(self, i, (base4 + 3) & (SM_GROUPS - 1)));
                self.mixer.inputs[base4 + 3] = v;
            }
            // The x86 window sits past the long-context window, one fixed slot per bit,
            // through the model's own counter table. A slot whose precondition does not
            // hold is written as zero and its weight is never touched.
            if self.exp4 & X86_MASK != 0 {
                let bx = base4 + LONG_WINDOW;
                for k in 0..X86_WINDOW + X86_SECOND_WINDOW {
                    if self.exp4 & (X86_ROLE << k) != 0 && self.x86_live[k] {
                        let i = (self.h_x86[k] ^ c0.wrapping_mul(0x6B43_9E2D)) as usize & self.mask;
                        let v = self
                            .tb
                            .stretch(R::read(self, i, (bx + k) & (SM_GROUPS - 1)));
                        self.mixer.inputs[bx + k] = v;
                    } else {
                        self.mixer.inputs[bx + k] = 0;
                    }
                }
            }
            // The dedicated table keeps its own slot space, so these two touch no
            // context group and `sm`/`w_isse` stay the size every lane has.
            for (k, bit) in [LONG_DED8, LONG_DED12].into_iter().enumerate() {
                if self.exp4 & bit != 0 {
                    let mix = if k == 0 { 0x6B43_9E2D } else { 0x3C6E_F372 };
                    let i = (self.h_long[k] ^ c0.wrapping_mul(mix)) as usize & self.long_mask();
                    self.long_idx[k] = i;
                    let v = self.tb.stretch(self.long_p(i));
                    self.mixer.inputs[base4 + 4 + k] = v;
                }
            }
        }
        // The JSON member-value window (`exp3` bit 12): two inputs through the model's own
        // counter table, at fixed slots past every other window.
        if self.json_val {
            for k in 0..JSON_WINDOW {
                let i = (self.h_json[k] ^ c0.wrapping_mul(0x7FEB_352D)) as usize & self.mask;
                let group = (self.json_base + k) & (SM_GROUPS - 1);
                let v = self.tb.stretch(R::read(self, i, group));
                self.mixer.inputs[self.json_base + k] = v;
            }
        }
        let mp = self.match_prediction();
        self.mixer.inputs[idx_match] = if self.exp2 & 0x2000 != 0 {
            // Learned confidence: the same information the constant encodes, read out of a
            // table that is trained on the block instead of fixed.
            match mp {
                Some(b) => {
                    let lenb = match self.match_len {
                        0..=3 => 0,
                        4..=7 => 1,
                        8..=15 => 2,
                        16..=23 => 3,
                        24..=31 => 4,
                        32..=47 => 5,
                        48..=63 => 6,
                        64..=95 => 7,
                        96..=127 => 8,
                        128..=191 => 9,
                        192..=255 => 10,
                        256..=383 => 11,
                        384..=511 => 12,
                        512..=767 => 13,
                        768..=1023 => 14,
                        _ => 15,
                    };
                    let idx = (lenb * 2 + b as usize) * 8 + self.bitpos as usize;
                    self.sm_match_idx = idx;
                    let p = ((self.sm_match[idx] >> 4) as u32).clamp(1, P_MAX - 1);
                    self.tb.stretch(p)
                }
                None => 0,
            }
        } else {
            match mp {
                Some(b) => {
                    let conf = (self.match_len as i32).min(32) * self.match_conf + 128;
                    if b == 0 {
                        conf
                    } else {
                        -conf
                    }
                }
                None => 0,
            }
        };
        if self.model.has_match2() {
            let mp2 = self.match2_prediction();
            self.mixer.inputs[idx_match2] = match mp2 {
                Some(b) => {
                    let conf = (self.match2_len as i32).min(64) * 48 + 256;
                    if b == 0 {
                        conf
                    } else {
                        -conf
                    }
                }
                None => 0,
            };
        }
        self.mixer.inputs[idx_bias] = 256; // bias
        mp
    }

    fn predict(&mut self) -> u32 {
        let c0 = self.c0;
        let nord = self.model.orders().len();
        // The counter mode is fixed by the model (`new`), so it is decided once here
        // instead of once per input inside `p0`: `feed` is monomorphised on the
        // reader, the branch leaves the input loop, and the three arms cover every
        // shipped model - merged pair slots, the plain counter table, everything else.
        let mp = match self.ctr() {
            Ctr::Pair => self.feed::<PairRead>(c0, nord),
            Ctr::Tab => self.feed::<TabRead>(c0, nord),
            Ctr::Other => self.feed_generic(c0, nord),
        };

        let len_bucket = match mp {
            None => 0usize,
            Some(_) => match self.match_len {
                0..=7 => 1,
                8..=15 => 2,
                16..=31 => 3,
                32..=63 => 4,
                64..=127 => 5,
                _ => 6,
            },
        };
        let ctx = if self.exp & 32 != 0 {
            // Switch 32 (0x20): the match-length selector, sharpened by the high nibble
            // of the previous byte. 2048 -> 32768 mixer contexts (the measurement log §2.61).
            ((c0 & 0xFF) as usize) | (len_bucket << 8) | (((self.prev_byte >> 4) as usize) << 11)
        } else if self.exp & 2 != 0 {
            ((c0 & 0xFF) as usize) | (len_bucket << 8)
        } else {
            ((c0 & 0xFF) as usize) | ((mp.is_some() as usize) << 8)
        };
        let mut p = self.mixer.mix(self.tb, ctx);
        if self.exp2 & 0x1000 != 0 {
            // (previous byte's high nibble, bit position, whether a match is live): a
            // set that says nothing about c0, so it weighs the inputs on a different
            // axis than the main selector.
            let ctxb = ((self.prev_byte >> 4) as usize) * 16
                + (self.bitpos as usize) * 2
                + mp.is_some() as usize;
            // Every mixer owns its own input array and `mix` reads `inputs[..n]`, so the
            // second one has to be handed the vector `feed` just built. Without this copy
            // it mixed zeros: `squash(0)` was its answer in every context on every bit,
            // whatever its weights learned, and the switch measured a constant pull
            // toward even odds instead of a second opinion.
            self.mixer_b.inputs = self.mixer.inputs;
            let pb = self.mixer_b.mix(self.tb, ctxb);
            p = (p + pb + 1) >> 1;
        }
        let apm1_ctx = if self.sharp_apm {
            ((self.prev_byte as usize) << 8) | (c0 & 0xFF) as usize
        } else {
            self.prev_byte as usize
        };
        if ablate::on(ablate::SSE) {
            return p;
        }
        let a1 = self.apm1.pp(self.tb, p, apm1_ctx);
        let apm2_ctx = if self.exp & 8192 != 0 {
            (((self.prev_byte >> 4) as usize) << 8) | (c0 & 0xFF) as usize
        } else {
            (c0 & 0xFF) as usize
        };
        let a2 = self.apm2.pp(self.tb, p, apm2_ctx);
        // Third SSE stage keyed on (match confidence, partial byte): an APM is a
        // small adaptive map, so unlike the mixer it gains from a sharper context
        // instead of diluting.
        if self.model.has_match_sse() {
            let mstate = match mp {
                None => 0usize,
                Some(_) if self.model.match_sse_buckets() == 3 => {
                    if self.match_len < 16 {
                        1
                    } else {
                        2
                    }
                }
                Some(_) if self.exp & 4 != 0 => match self.match_len {
                    0..=3 => 1,
                    4..=7 => 2,
                    8..=15 => 3,
                    16..=31 => 4,
                    32..=63 => 5,
                    64..=127 => 6,
                    128..=191 => 7,
                    _ => 8,
                },
                Some(_) => match self.match_len {
                    0..=7 => 1,
                    8..=15 => 2,
                    16..=31 => 3,
                    32..=63 => 4,
                    _ => 5,
                },
            };
            let a3 = self
                .apm3
                .pp(self.tb, p, mstate * 256 + (c0 & 0xFF) as usize);
            let w = self.sse_weights;
            let mut tot = w[0] + w[1] + w[2] + w[3];
            let mut sum = p * w[0] + a1 * w[1] + a2 * w[2] + a3 * w[3];
            // Whether the match-byte stage produced a live prediction this bit; the
            // second layer below uses it both as an input and as a gate.
            let mut a4_live = 0u32;
            let mut a4 = 0u32;
            // Fourth stage (`exp` bit 4): the same refinement keyed on the byte the
            // match model expects. It is only a prediction when a match is live, so
            // it joins the blend with weight 2 then and weight 0 otherwise - the
            // table still has to be walked every bit so its own state stays in
            // step with the decoder's.
            if self.exp & 256 != 0 {
                // `match_ok` alone is not the condition: it stays true until the
                // *next* match is found, so it also covers positions where the bits
                // seen so far already contradict the expected byte. `mp` is the
                // live prediction (prefix still agrees), which is what a stage
                // keyed on that byte needs.
                let live = mp.is_some();
                let key = if live {
                    ((self.match_byte as usize) << 8) | (c0 & 0xFF) as usize
                } else {
                    0
                };
                let s4 = self.apm_mb.pp(self.tb, p, key);
                let w4 = if self.exp & 512 != 0 { 1 } else { 2 };
                if live {
                    sum += s4 * w4;
                    tot += w4;
                    a4 = s4;
                    a4_live = 1;
                }
            }
            // The agreement stage ([`AGREE_APM`]): one more term in the weighted sum,
            // refining `p`, in the position `apm3` and `apm_mb` occupy. `pp` runs on every
            // bit - the no-match cell included - so `update` trains the cell this bit
            // selected; only a live prediction is weighed into the sum.
            if self.exp4 & AGREE_APM != 0 {
                let (key, live) = match self.match_prediction() {
                    Some(expected) => {
                        let agree = usize::from((p >= P_MAX / 2) as u32 == expected);
                        ((2 - agree) * 256 + (self.c0 & 0xFF) as usize, true)
                    }
                    None => (0, false),
                };
                let s = self.apm_agree.pp(self.tb, p, key);
                if live {
                    sum += s * AGREE_WEIGHT;
                    tot += AGREE_WEIGHT;
                }
            }
            let first = div_recip(sum, tot).clamp(1, P_MAX - 1);
            // Second layer (`exp2` bit 0): the four or five probability sources above
            // are combined by a fixed average today. They are not equally good -
            // which one to trust depends on the match state, the byte position and
            // how far into the byte the coder is - so the same information is fed to a
            // mixer that learns the combination instead.
            if self.exp2 & 1 == 0 {
                return first;
            }
            let tb = self.tb;
            let inputs = [
                tb.stretch(first),
                tb.stretch(a1),
                tb.stretch(a2),
                tb.stretch(a3),
                if a4_live != 0 { tb.stretch(a4) } else { 0 },
            ];
            self.mixer2.inputs[..5].copy_from_slice(&inputs);
            let ctx2 =
                (len_bucket * 16 + (self.prev_byte >> 4) as usize) * 8 + self.bitpos as usize;
            let q = self.mixer2.mix(tb, ctx2);
            // Two more SSE stages (`exp2` bits 1 and 2) refine the *second layer's*
            // output, the way `apm1`-`apm3` refine the first mixer's: a stage sees a
            // sharper context than the layer it corrects, which is where an APM pays.
            let mut acc = q * 2;
            let mut n = 2u32;
            if self.exp2 & 2 != 0 {
                let r = self
                    .apm4
                    .pp(tb, q, ((self.bitpos as usize) << 8) | (c0 & 0xFF) as usize);
                acc += r;
                n += 1;
            }
            if self.exp2 & 4 != 0 {
                let r = self
                    .apm5
                    .pp(tb, q, (len_bucket << 8) | (c0 & 0xFF) as usize);
                acc += r;
                n += 1;
            }
            div_recip(acc, n).clamp(1, P_MAX - 1)
        } else {
            self.apm3.pp(self.tb, p, 0);
            ((p + a1 + 2 * a2) >> 2).clamp(1, P_MAX - 1)
        }
    }

    /// Feed known bytes through the model without coding them. Used to prime the
    /// model with a dictionary: every table, the word state and the match model
    /// see the bytes exactly as if they had been coded, so the next byte is
    /// predicted from dictionary context.
    ///
    /// `predict` must run before `update`: the mixer stores the last input vector
    /// and `update` trains on it. Neither call touches the range coder, so the
    /// dictionary costs bits only in encode/decode *time*, never in the payload,
    /// and both sides stay bit-identical.
    fn prime(&mut self, data: &[u8]) {
        for pos in 0..data.len() {
            self.new_byte(data, pos);
            let byte = data[pos];
            for j in (0..8).rev() {
                let _ = self.predict();
                self.update(((byte >> j) & 1) as u32);
            }
        }
    }

    fn update(&mut self, bit: u32) {
        // Ask for the *next* bit's counter slots before this bit's bookkeeping runs.
        //
        // `c0` for the next bit is `(c0 << 1) | bit`, so it is known the moment the bit
        // is, and the addresses only need the context hashes - which do not move inside a
        // byte. Everything after this line (the mixer, the SSE stages, the fifteen counter
        // writes) is long enough to cover a DRAM miss, and the next `feed` then reads lines
        // that have already arrived. Bit-identical: a prefetch changes no state.
        self.prefetch_next((self.c0 << 1) | bit);
        let nord = self.model.orders().len();
        let predicted = self.match_prediction();
        let predicted2 = if self.model.has_match2() {
            self.match2_prediction()
        } else {
            None
        };
        // paq8 warms the mixer up with a larger step and settles down after the
        // first blocks (`exp` bit 3): a fresh weight vector starts at 1/n, which is
        // nowhere near right for this block, and one learning rate cannot serve
        // both phases.
        // Warm-up schedule: three extra shifts during the first 32 KiB, then one
        // fewer per doubling of the block position, converging on the shipped rate.
        // A single step (V14's first version) helps short structured blocks but is
        // too coarse for long ones, where two thirds of the block would still run at
        // the fast rate.
        let lr = if self.exp & 8 != 0 || self.model.warm3() {
            let phase = match self.seen {
                0..=32767 => 3,
                32768..=131071 => 2,
                131072..=524287 => 1,
                _ => 0,
            };
            self.mixer_lr.saturating_sub(phase)
        } else if self.model.warm_lr() && self.seen < (64 << 10) {
            self.mixer_lr.saturating_sub(3)
        } else {
            self.mixer_lr
        };
        // Per-context learning rate (`exp3` bit 14). One shift for every context is a
        // compromise: a context reached for the first time still holds weights at
        // `1/n` and wants a long step, while one that has seen thousands of bits has
        // settled and wants a short one, because what is left of its error is noise.
        // The counter is per context and saturates, so both ends of the block see the
        // same rule and neither depends on how long the block is.
        let lr = if self.lr_ctx {
            let h = self.mix_hits[self.mixer.last_ctx];
            let [w1, w2, cl] = self.lr_sched;
            let (fs, w1, w2, cl) = (self.lr_step, w1, w2, cl);
            let warm = if h < w1 {
                fs
            } else if h < w2 {
                1
            } else {
                0
            };
            let cool = if h >= cl { 1 } else { 0 };
            if h < 255 {
                self.mix_hits[self.mixer.last_ctx] = h + 1;
            }
            (lr + cool).saturating_sub(warm)
        } else {
            lr
        };
        self.mixer.update(bit, lr);
        if self.exp2 & 0x1000 != 0 {
            self.mixer_b.update(bit, lr);
        }
        if !ablate::on(ablate::SSE) {
            self.apm1.update(bit);
            self.apm2.update(bit);
            self.apm3.update(bit);
        }
        if self.exp & 256 != 0 && self.model.has_match_sse() {
            self.apm_mb.update(bit);
        }
        // The agreement stage sits *after* the lane's own blend, so unlike `apm_mb` it is
        // trained on every lane and outside the `has_match_sse` gate -
        // `predict`'s `agree_stage` is the last thing every path runs.
        if self.exp4 & AGREE_APM != 0 {
            self.apm_agree.update(bit);
        }
        // The second layer trains on the same input vector `predict` stored, and the
        // two extra SSE stages only exist inside it, so they follow its switch.
        if self.exp2 & 1 != 0 && self.model.has_match_sse() {
            self.mixer2.update(bit, lr);
            if self.exp2 & 2 != 0 {
                self.apm4.update(bit);
            }
            if self.exp2 & 4 != 0 {
                self.apm5.update(bit);
            }
        }
        if self.exp2 & 0x2000 != 0 && predicted.is_some() {
            // Train the learned match confidence on the bit that actually arrived.
            //
            // The guard is `predicted`, not the input slot: the slot holds
            // `stretch(p)` of the learned probability, and the table starts every slot
            // at p = 1/2 (`32768 >> 4 == 2048`), whose stretch is *zero*. Reading the
            // slot -- "non-zero exactly when the match model produced a live
            // prediction" -- was therefore false on the first visit of every slot and
            // stayed false, because the only writer was behind it: the whole `exp2`
            // bit 13 feature sat at 1/2 for the life of the block and measured nothing.
            let slot = self.sm_match_idx;
            let v = self.sm_match[slot];
            let p = (v >> 4) as i32;
            let c = (v & 15) as usize;
            let target = if bit == 1 { 4096 } else { 0 };
            let np = (p + (((target - p) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
            let nc = if c < 15 { c + 1 } else { 15 } as u16;
            self.sm_match[slot] = ((np as u16) << 4) | nc;
        }
        // Same hoist as `predict`: one branch per bit, then a monomorphised body.
        if !ablate::on(ablate::TRAIN) {
            match self.ctr() {
                Ctr::Pair => self.train::<PairWrite>(bit, nord),
                Ctr::Tab => self.train::<TabWrite>(bit, nord),
                Ctr::Other => self.train_generic(bit, nord),
            }
        }
        if let Some(pb) = predicted {
            if pb != bit {
                self.match_ok = false;
            }
        }
        if self.model.has_match2() {
            if let Some(pb) = predicted2 {
                if pb != bit {
                    self.match2_ok = false;
                }
            }
        }
        self.c0 = (self.c0 << 1) | bit;
        self.bitpos += 1;
    }

    /// Train every live counter slot on `bit`, writing through `W`.
    ///
    /// `update`'s bump loop moved out for the same reason `feed` was: the mode branch
    /// runs once per bit, not once per slot, and `W` is inlined into the loop body.
    #[inline(never)]
    fn train_generic(&mut self, bit: u32, nord: usize) {
        self.train::<GenericWrite>(bit, nord);
    }

    #[inline]
    fn train<W: SlotWrite>(&mut self, bit: u32, nord: usize) {
        // Measurement only (`variant`, feature `cm-ablate`): the merged-slot lane is the
        // hot one and its per-slot read-modify-write is the stage the round-8 profile
        // blames for 15 % of the bit loop, so two rewrites of it live beside this body.
        // Both are byte-identical to it by construction; with the feature off
        // `variant::on` is a constant `false` and both calls are deleted.
        if W::PAIR {
            if variant::on(variant::V_TRAIN_BATCH) {
                if self.train_pair_batch(bit, nord) {
                    return;
                }
            } else if variant::on(variant::V_TRAIN_SPLIT) {
                self.train_pair_split(bit, nord);
                return;
            }
        }
        // The same twelve slots `feed` just read, at the same indices: `c0` has not moved
        // since (it shifts at the end of `update`), so re-hashing here is pure work and
        // `probe_idx` carries the answer across. The slots themselves are still read and
        // written by `W`, because two contexts can hash to one slot in the same bit and
        // the later write must observe the earlier one.
        for i in 0..self.model.orders().len() {
            W::write(self, self.probe_idx[i], bit, i);
        }
        for k in 0..NWORD {
            W::write(self, self.probe_idx[nord + k], bit, nord + k);
        }
        W::write(self, self.probe_idx[nord + 2], bit, nord + 2);
        if self.model.has_sparse() {
            W::write(self, self.probe_idx[nord + 3], bit, nord + 3);
        }
        if self.model.has_stride() {
            W::write(self, self.probe_idx[nord + 4], bit, nord + 4);
            W::write(self, self.probe_idx[nord + 5], bit, nord + 5);
            for k in 0..self.n_extra {
                let h = self.h_extra[k];
                let i = (h ^ self.c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask;
                W::write(self, i, bit, nord + 6 + k);
            }
            if self.model.has_line() {
                // The two line-aligned contexts were predicted and never trained, so V23
                // measured byte-identical to V11: an untrained counter is a constant input
                // the mixer can only learn to ignore. Training them is what makes the
                // model do anything at all.
                for k in 0..2 {
                    let i =
                        (self.h_line[k] ^ self.c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask;
                    W::write(self, i, bit, nord + 7 + k);
                }
            }
            if self.model.has_record() && self.record > 0 {
                for (k, h) in [self.h_rec1, self.h_rec2, self.h_rec3]
                    .into_iter()
                    .enumerate()
                {
                    let i = (h ^ self.c0.wrapping_mul(0x2545_F491)) as usize & self.mask;
                    W::write(self, i, bit, nord + 10 + k);
                }
            }
        }
        let base = self.base_exp;
        if self.exp2 & 0x10 != 0 {
            for k in 0..2 {
                let i = (self.h_ind[k] ^ self.c0.wrapping_mul(0x1655_1E1D)) as usize & self.mask;
                W::write(self, i, bit, base + k);
            }
        }
        if self.exp2 & 0x20 != 0 {
            for k in 0..2 {
                let i =
                    (self.h_sparse2[k] ^ self.c0.wrapping_mul(0x6B43_9E2D)) as usize & self.mask;
                W::write(self, i, bit, base + 2 + k);
            }
        }
        if self.exp2 & 0x80 != 0 {
            for k in 0..2 {
                let i = (self.h_col[k] ^ self.c0.wrapping_mul(0x3C6E_F372)) as usize & self.mask;
                W::write(self, i, bit, base + 4 + k);
            }
        }
        if self.exp2 & 0x100 != 0 {
            let i = (self.h_ind[2] ^ self.c0.wrapping_mul(0x5BD1_E995)) as usize & self.mask;
            W::write(self, i, bit, base + 6);
        }
        if self.exp2 & 0x4000 != 0 {
            let i = (self.h_word_ind ^ self.c0.wrapping_mul(0x4C9F_1D33)) as usize & self.mask;
            W::write(self, i, bit, base + 8);
        }
        // The long-context window, at the slots and hashes `feed` read (see there):
        // `c0` has not moved since, so the indices are the same and the four shared
        // inputs go through the same counter writer as every other group.
        if self.exp4 != 0 {
            let base4 = base
                + if self.exp2 & (0x1f0 | 0x4000) != 0 {
                    10
                } else {
                    0
                };
            if self.exp4 & LONG_ORDER8 != 0 {
                let i = (self.h_long[0] ^ self.c0.wrapping_mul(0x51ED_2701)) as usize & self.mask;
                W::write(self, i, bit, base4 & (SM_GROUPS - 1));
            }
            if self.exp4 & LONG_ORDER12 != 0 {
                let i = (self.h_long[1] ^ self.c0.wrapping_mul(0x51ED_2701)) as usize & self.mask;
                W::write(self, i, bit, (base4 + 1) & (SM_GROUPS - 1));
            }
            if self.exp4 & WORD_POS != 0 {
                let i = (self.h_wordpos ^ self.c0.wrapping_mul(0xC2B2_AE35)) as usize & self.mask;
                W::write(self, i, bit, (base4 + 2) & (SM_GROUPS - 1));
            }
            if self.exp4 & SKIP_248 != 0 {
                let i = (self.h_skipgram ^ self.c0.wrapping_mul(0x4F1B_BCD3)) as usize & self.mask;
                W::write(self, i, bit, (base4 + 3) & (SM_GROUPS - 1));
            }
            for (k, b) in [LONG_DED8, LONG_DED12].into_iter().enumerate() {
                if self.exp4 & b != 0 {
                    let i = self.long_idx[k];
                    self.bump_long(i, bit);
                }
            }
            // The x86 window, at the slots `feed` read: same hashes, same salt, same
            // `c0`. A slot whose precondition was false was never read, so writing it here
            // would train a counter on a byte it did not predict.
            for k in 0..X86_WINDOW + X86_SECOND_WINDOW {
                if self.exp4 & (X86_ROLE << k) != 0 && self.x86_live[k] {
                    let i =
                        (self.h_x86[k] ^ self.c0.wrapping_mul(0x6B43_9E2D)) as usize & self.mask;
                    W::write(self, i, bit, (base4 + LONG_WINDOW + k) & (SM_GROUPS - 1));
                }
            }
        }
    }

    /// Every slot and context group `train` is about to write, in the order the shipped
    /// body writes them, computed once.
    ///
    /// The shipped body walks the families by hand because each one has its own hash and
    /// its own switch, and it is what it is because that is the shape the optimiser wants
    /// for a body that writes each slot as it finds it. A body that wants *all* the
    /// addresses first - to issue the loads before the first store - needs them in one
    /// array, and deriving the list a second way is how the two bodies would drift apart.
    /// So there is one list, here, and every candidate body in this file walks it.
    ///
    /// Not `&mut self`: nothing here writes, so a candidate body can hold the list while
    /// it mutates the tables.
    #[inline]
    fn train_slots(
        &self,
        nord: usize,
        idx: &mut [usize; MAXINPUTS],
        grp: &mut [u8; MAXINPUTS],
    ) -> usize {
        // The counter is passed in, not captured: a `macro_rules!` local is hygienic, so a
        // `n` inside the expansion would be a different `n`.
        macro_rules! push {
            ($c:ident, $i:expr, $g:expr) => {{
                idx[$c] = $i;
                grp[$c] = $g as u8;
                $c += 1;
            }};
        }
        let mut n = 0usize;
        let c0 = self.c0;
        for i in 0..self.model.orders().len() {
            push!(n, self.probe_idx[i], i);
        }
        for k in 0..NWORD {
            push!(n, self.probe_idx[nord + k], nord + k);
        }
        push!(n, self.probe_idx[nord + 2], nord + 2);
        if self.model.has_sparse() {
            push!(n, self.probe_idx[nord + 3], nord + 3);
        }
        if self.model.has_stride() {
            push!(n, self.probe_idx[nord + 4], nord + 4);
            push!(n, self.probe_idx[nord + 5], nord + 5);
            for k in 0..self.n_extra {
                let h = self.h_extra[k];
                push!(
                    n,
                    (h ^ c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask,
                    nord + 6 + k
                );
            }
            if self.model.has_line() {
                for k in 0..2 {
                    let h = self.h_line[k];
                    push!(
                        n,
                        (h ^ c0.wrapping_mul(0x27D4_EB2F)) as usize & self.mask,
                        nord + 7 + k
                    );
                }
            }
            if self.model.has_record() && self.record > 0 {
                for (k, h) in [self.h_rec1, self.h_rec2, self.h_rec3]
                    .into_iter()
                    .enumerate()
                {
                    push!(
                        n,
                        (h ^ c0.wrapping_mul(0x2545_F491)) as usize & self.mask,
                        nord + 10 + k
                    );
                }
            }
        }
        let base = self.base_exp;
        // The probe channel's four families, as (switch bit, hash, mixer salt, offset): the
        // same eight groups the shipped body writes, in the same order.
        let probe_slots: [(u16, u32, u32, usize); 8] = [
            (0x10, self.h_ind[0], 0x1655_1E1D, 0),
            (0x10, self.h_ind[1], 0x1655_1E1D, 1),
            (0x20, self.h_sparse2[0], 0x6B43_9E2D, 2),
            (0x20, self.h_sparse2[1], 0x6B43_9E2D, 3),
            (0x80, self.h_col[0], 0x3C6E_F372, 4),
            (0x80, self.h_col[1], 0x3C6E_F372, 5),
            (0x100, self.h_ind[2], 0x5BD1_E995, 6),
            (0x4000, self.h_word_ind, 0x4C9F_1D33, 8),
        ];
        for (bit, h, mul, off) in probe_slots {
            if self.exp2 & bit != 0 {
                push!(
                    n,
                    (h ^ c0.wrapping_mul(mul)) as usize & self.mask,
                    base + off
                );
            }
        }
        // The long-context word's four shared-table inputs, at the slots and salts
        // `feed` reads them (the two dedicated-table bits are not in this list: they
        // live in `t_long`, which no `W` writer touches).
        if self.exp4 & EXP4_MASK != 0 {
            let base4 = base
                + if self.exp2 & (0x1f0 | 0x4000) != 0 {
                    10
                } else {
                    0
                };
            let long_slots: [(u16, u32, u32, usize); 4] = [
                (LONG_ORDER8, self.h_long[0], 0x51ED_2701, 0),
                (LONG_ORDER12, self.h_long[1], 0x51ED_2701, 1),
                (WORD_POS, self.h_wordpos, 0xC2B2_AE35, 2),
                (SKIP_248, self.h_skipgram, 0x4F1B_BCD3, 3),
            ];
            for (bit, h, mul, off) in long_slots {
                if self.exp4 & bit != 0 {
                    push!(
                        n,
                        (h ^ c0.wrapping_mul(mul)) as usize & self.mask,
                        base4 + off
                    );
                }
            }
        }
        n
    }

    /// The StateMap cell a group reads in this bit. Under `V_TRAIN_STASH` this is the copy
    /// `pair_mix` left behind while mixing the same group, which is the same value: a
    /// group's 256-cell window is disjoint from every other group's, so no other group's
    /// update in this bit can have moved it.
    #[inline(always)]
    fn sm_read(&self, g: usize, st: usize) -> u32 {
        if variant::on(variant::V_TRAIN_STASH) {
            self.sm_v[g & (SM_GROUPS - 1)].get() as u32
        } else {
            self.sm[g * 256 + st] as u32
        }
    }

    /// `bump_pair`'s slot half for one 32-bit merged slot, as a pure function.
    #[inline(always)]
    fn pair_slot_next(&self, slot: u32, bit: u32) -> u32 {
        let lo = slot & 0xFFFF;
        let hi = slot >> 16;
        let cc = (lo & 15) as usize;
        let pc = (lo >> 4) as i32;
        let target0 = if bit == 0 { 4096 } else { 0 };
        let npc = (pc + (((target0 - pc) * ADAPT_RECIP[cc]) >> 16)).clamp(1, 4095) as u32;
        let ncc = if cc < 15 { cc + 1 } else { 15 } as u32;
        let (n0, n1) = self.discount((hi >> 4) as u32, (hi & 15) as u32, bit);
        (((n0 << 4) | n1) << 16) | ((npc << 4) | ncc)
    }

    /// `bump_pair`'s per-group half: one group's StateMap cell and its weight.
    #[inline(always)]
    fn pair_group_next(&mut self, bit: u32, g: usize, sm_slot: usize, p_st: i32, p_tab: i32) {
        let v = self.sm[sm_slot];
        let w = self.w_isse[g * 2];
        let pr = self.pred[g & (SM_GROUPS - 1)].get() as i32;
        let err = ((bit as i32) << PROB_BITS) - pr;
        self.w_isse[g * 2] = (w + (((p_tab - p_st) * err) >> 8)).clamp(-(1 << 16), 1 << 16);
        let c = (v & 15) as usize;
        let target = if bit == 1 { 4096 } else { 0 };
        let np = (p_st + (((target - p_st) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
        let nc = if c < 15 { c + 1 } else { 15 } as u16;
        self.sm[sm_slot] = ((np as u16) << 4) | nc;
    }

    /// Merged-slot `train` in two sweeps: the 32-bit slot's own read-modify-write, which
    /// two colliding contexts force to stay in order, and then the per-group StateMap and
    /// weight halves, whose cells are disjoint across groups and therefore commute.
    ///
    /// The values the second sweep needs are read by the first: the StateMap index is the
    /// counts pair the slot holds *at the moment the sequential body would have read it*,
    /// which is exactly what the sequential first sweep leaves behind.
    #[inline]
    fn train_pair_split(&mut self, bit: u32, nord: usize) {
        let mut idx = [0usize; MAXINPUTS];
        let mut grp = [0u8; MAXINPUTS];
        let n = self.train_slots(nord, &mut idx, &mut grp);
        let mut st = [0u32; MAXINPUTS];
        let mut low = [0u32; MAXINPUTS];
        for i in 0..n {
            let slot = self.t_pair[idx[i]];
            self.t_pair[idx[i]] = self.pair_slot_next(slot, bit);
            st[i] = slot >> 16;
            low[i] = slot & 0xFFFF;
        }
        for i in 0..n {
            let g = grp[i] as usize;
            let p_tab = 4096 - ((low[i] >> 4) as i32);
            let sm_slot = g * 256 + st[i] as usize;
            // Live, not stashed: two contexts can share a slot, and then the second
            // one's StateMap index is the *post*-first-update counts pair - the value
            // `pair_mix` saw belongs to the first. The batch body is the one that can
            // prove the slots distinct, so it is the one that may reuse the cell.
            let p_st = (self.sm[sm_slot] >> 4) as i32;
            self.pair_group_next(bit, g, sm_slot, p_st, p_tab);
        }
    }

    /// Merged-slot `train` as one batch.
    ///
    /// The shipped body interleaves one load, twenty-odd instructions of arithmetic and two
    /// stores per slot, so the next slot's load has to be ordered against the last slot's
    /// store and the read-modify-writes become one dependency chain through the store
    /// buffer. Here the addresses are computed once, the 32-bit slots are all loaded, the
    /// StateMap cells are all loaded, the arithmetic runs, and only then do the stores go
    /// out. Returns `false` - before writing anything - for a bit whose slots are not all
    /// distinct, because then the order is part of the model's arithmetic and the caller's
    /// sequential body is the only correct one.
    #[inline]
    fn train_pair_batch(&mut self, bit: u32, nord: usize) -> bool {
        let mut idx = [0usize; MAXINPUTS];
        let mut grp = [0u8; MAXINPUTS];
        let n = self.train_slots(nord, &mut idx, &mut grp);
        let mut dup = false;
        for i in 1..n {
            for j in 0..i {
                dup |= idx[i] == idx[j];
            }
        }
        if dup {
            return false;
        }
        // Every load this bit will need, issued before the first store: the fifteen
        // 32-bit merged slots first, then the fifteen StateMap cells their counts pairs
        // index. That is the whole point of the body - the shipped one cannot start the
        // next slot's load until the store buffer has answered for the last one's store.
        let mut slot = [0u32; MAXINPUTS];
        let mut smv = [0u32; MAXINPUTS];
        for i in 0..n {
            slot[i] = self.t_pair[idx[i]];
        }
        for i in 0..n {
            smv[i] = self.sm_read(grp[i] as usize, (slot[i] >> 16) as usize);
        }
        for i in 0..n {
            self.t_pair[idx[i]] = self.pair_slot_next(slot[i], bit);
        }
        for i in 0..n {
            let g = grp[i] as usize;
            let p_tab = 4096 - ((slot[i] & 0xFFFF) >> 4) as i32;
            let sm_slot = g * 256 + (slot[i] >> 16) as usize;
            self.pair_group_next(bit, g, sm_slot, (smv[i] >> 4) as i32, p_tab);
        }
        true
    }
}

// ------------------------------------------------ measurement-only ablations

/// One stage of the bit loop, skipped on demand (`feature = "cm-ablate"`, `CM_ABLATE`).
///
/// Not a codec feature: with the feature off the function is a constant `false` that the
/// optimiser deletes, and with it on the payload is deliberately *not* what the model would
/// have coded. It exists so a measurement probe can produce the stage table in the round
/// report by removing one line of work at a time instead of guessing from the outside.
/// It is never enabled for a build that writes an archive anyone keeps.
#[cfg(feature = "cm-ablate")]
mod ablate {
    use std::sync::atomic::{AtomicU32, Ordering};
    pub const PAIR: u32 = 1 << 0;
    pub const MIX: u32 = 1 << 1;
    pub const SSE: u32 = 1 << 2;
    pub const TRAIN: u32 = 1 << 3;
    pub const RC: u32 = 1 << 4;
    pub const NOPF: u32 = 1 << 5;
    static M: AtomicU32 = AtomicU32::new(u32::MAX);
    #[inline(always)]
    pub fn on(bit: u32) -> bool {
        let m = match M.load(Ordering::Relaxed) {
            u32::MAX => {
                let v = std::env::var("CM_ABLATE")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                M.store(v, Ordering::Relaxed);
                v
            }
            v => v,
        };
        m & bit != 0
    }
    /// Set the mask from a probe, so both arms of an A/B can run **inside one process**,
    /// alternating rep by rep. A cross-process A/B on this machine is worthless: other
    /// contributors' series move the same workload by 2-3x between runs.
    pub fn set_ablate(mask: u32) {
        M.store(mask, Ordering::Relaxed);
    }
}

#[cfg(feature = "cm-ablate")]
pub use ablate::set_ablate;

/// The same switches, one level down: **candidate implementations of a stage, which are
/// byte-identical to the shipped ones by construction**, so a probe can A/B a rewrite of
/// the hot loop inside one process without the archive ever differing between the arms.
///
/// `ablate` answers "what does this stage cost?" by deleting it. This answers "is the new
/// body faster than the old one?" by running both. That distinction matters because the
/// two questions need the same thing - one process, alternating arms - but only the second
/// one may be used to decide what ships: an ablation's arm cannot produce an archive, so
/// its speed is not a speed anyone can have.
///
/// A set bit means "run the candidate body". With the feature off the accessor is a
/// constant `false` and every candidate disappears from the shipped code.
#[cfg(feature = "cm-ablate")]
mod variant {
    use std::sync::atomic::{AtomicU32, Ordering};
    /// `train`'s merged-slot body split in two: the 32-bit slot's own read-modify-write
    /// stays sequential (two groups can hash to one slot), the per-group StateMap and
    /// weight halves move to a second sweep, where every address is independent.
    pub const V_TRAIN_SPLIT: u32 = 1 << 0;
    /// `train`'s merged-slot body as one batch: every slot address computed once, every
    /// 32-bit load issued before any store, every store issued back to back. Falls back to
    /// the sequential body for a bit whose slots are not all distinct.
    pub const V_TRAIN_BATCH: u32 = 1 << 1;
    /// `train` reuses the StateMap value `predict` read for the same group instead of
    /// reading the cell a second time (the groups' cells are disjoint, so it is the same
    /// value).
    pub const V_TRAIN_STASH: u32 = 1 << 2;
    /// The mixer's dot product and weight update specialised on the input count, so the
    /// loops are unrolled instead of running against a runtime length.
    pub const V_MIX_DOT: u32 = 1 << 3;
    /// The mixer's weight update, the same way.
    pub const V_MIX_UPD: u32 = 1 << 4;
    /// The merged-slot lane's table accesses masked by the length of the table they index,
    /// so the bounds check - and the panic branch behind it - fold away.
    pub const V_TIGHT: u32 = 1 << 5;
    static M: AtomicU32 = AtomicU32::new(u32::MAX);
    #[inline(always)]
    pub fn on(bit: u32) -> bool {
        let m = match M.load(Ordering::Relaxed) {
            u32::MAX => {
                let v = std::env::var("CM_VARIANT")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                M.store(v, Ordering::Relaxed);
                v
            }
            v => v,
        };
        m & bit != 0
    }
    /// Set the mask from a probe, so both arms of an A/B run inside one process.
    pub fn set_variant(mask: u32) {
        M.store(mask, Ordering::Relaxed);
    }
}

#[cfg(feature = "cm-ablate")]
pub use variant::set_variant;

/// Live mixer inputs for a parameter set, so a probe can say which `n` it measured.
/// Measurement only: the value is `Mixer::new`'s argument and nothing else reads it.
#[cfg(feature = "cm-ablate")]
pub fn probe_n_inputs(p: &CmParams) -> usize {
    p.model.n_inputs()
        + if p.exp2 & (0x1f0 | 0x4000) != 0 {
            10
        } else {
            0
        }
        + if p.exp4 & EXP4_MASK != 0 {
            LONG_WINDOW
        } else {
            0
        }
        + if p.exp4 & X86_MASK != 0 {
            X86_WINDOW
        } else {
            0
        }
        + if p.json_val { JSON_WINDOW } else { 0 }
}

#[cfg(not(feature = "cm-ablate"))]
mod variant {
    #![allow(dead_code)]
    pub const V_TRAIN_SPLIT: u32 = 1 << 0;
    pub const V_TRAIN_BATCH: u32 = 1 << 1;
    pub const V_TRAIN_STASH: u32 = 1 << 2;
    pub const V_MIX_DOT: u32 = 1 << 3;
    pub const V_MIX_UPD: u32 = 1 << 4;
    pub const V_TIGHT: u32 = 1 << 5;
    #[inline(always)]
    pub fn on(_bit: u32) -> bool {
        false
    }
}

#[cfg(not(feature = "cm-ablate"))]
mod ablate {
    #![allow(dead_code)]
    pub const PAIR: u32 = 1 << 0;
    pub const MIX: u32 = 1 << 1;
    pub const SSE: u32 = 1 << 2;
    pub const TRAIN: u32 = 1 << 3;
    pub const RC: u32 = 1 << 4;
    pub const NOPF: u32 = 1 << 5;
    #[inline(always)]
    pub fn on(_bit: u32) -> bool {
        false
    }
}

// ------------------------------------------------------------------ prefetch

/// Hint one cache line in, or nothing on a target without the instruction.
///
/// The CM's counter table is 2^24..2^27 slots - 64 to 512 MiB - and the bit loop probes
/// it fifteen to twenty times per coded *bit* at hashed positions, so essentially every
/// probe is a DRAM access. Measured (an earlier benchmark: a measurement probe, 8 MiB enwik8,
/// the V20 pair lane): 407 ns/bit at 2^24 against 197 ns/bit at 2^16, i.e. **half of the
/// ratio lane's time is that table**. The accesses are independent, so the hardware
/// already overlaps them, and what is left is one latency per bit that nothing in the
/// bit's own arithmetic can fill. The next bit's slots, however, are known a moment
/// earlier than they are needed - `c0` for bit `n+1` follows from the bit `n` that
/// `update` has just been handed - so the next bit's lines can be asked for while this
/// bit is still being trained (`CmModel::prefetch_next`).
///
/// A prefetch is architecturally a hint: it cannot fault, cannot change memory and cannot
/// reorder anything observable, which is why a stale or out-of-range address is still
/// sound here and why this cannot make the archive differ by a byte.
#[inline(always)]
#[allow(unsafe_code)]
fn prefetch(addr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a hint with no architectural effect - it does not read
    // the address in any way that can fault, and it is not ordered against anything. The
    // caller only ever hands it an address inside a table the model is about to read.
    unsafe {
        core::arch::x86_64::_mm_prefetch(addr as *const i8, core::arch::x86_64::_MM_HINT_T0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = addr;
    }
}

/// Slot a context group probes at `c0`: one multiply-xor per group, masked to the table.
///
/// A named function rather than fifteen inlined expressions, because the prefetch has to
/// reproduce the very addresses `feed` will read. A slot the prefetch misses costs an
/// overlap; a slot it *computes differently* would be invisible in the archive and would
/// quietly hide the line that was needed. One definition, two users.
#[inline(always)]
fn slot_idx(h: u32, c0: u32, salt: u32, mask: usize) -> usize {
    ((h ^ c0.wrapping_mul(salt)) as usize) & mask
}

// The salts the context groups mix `c0` with. Frozen: they are part of the model, so
// changing one changes every archive byte (and `prefetch_next` has to agree with `feed`
// about all of them anyway).
const SALT_ORDER: u32 = 0x9E37_79B1;
const SALT_WORD: u32 = 0x85EB_CA6B;
const SALT_ORDER0: u32 = 0x2545_F491;
const SALT_SPARSE: u32 = 0xC2B2_AE35;
const SALT_LINE: u32 = 0x27D4_EB2F;
const SALT_IND: u32 = 0x1655_1E1D;
const SALT_SPARSE2: u32 = 0x6B43_9E2D;
const SALT_COL: u32 = 0x3C6E_F372;
const SALT_IND2: u32 = 0x5BD1_E995;
const SALT_WORD_IND: u32 = 0x4C9F_1D33;

/// `ceil(2^32 / d)` for the small divisors the probability blend averages over.
/// Slots 0 and 1 are unused: every divisor here is at least 2.
const RECIP32: [u32; 64] = {
    let mut t = [0u32; 64];
    let mut d = 2usize;
    while d < 64 {
        t[d] = ((1u64 << 32) / d as u64 + 1) as u32;
        d += 1;
    }
    t
};

/// `x / d` without the divider.
///
/// The blend at the end of `predict` averages its probability sources twice per
/// coded *bit* - once over the weights, once over the stages - and both divisors
/// are properties of the method byte, so `idiv` (20-26 cycles, unpipelined) sat on
/// the loop's serial chain for nothing. `x` is a weighted sum of 12-bit
/// probabilities, so it is below 2^24, and for `d` in 2..=15 with
/// `m = floor(2^32/d) + 1` the product `x * m >> 32` is exactly `floor(x / d)`:
/// the round-up error is under `x / 2^32 < 2^-8`, while a non-integral `x / d`
/// has a fraction of at least `1/15`. Anything outside that domain - a caller
/// that sets `sse_weights` by hand - takes the divider.
#[inline(always)]
fn div_recip(x: u32, d: u32) -> u32 {
    if d >= 2 && d <= 15 && x < (1 << 24) {
        let m = RECIP32[(d & 63) as usize] as u64;
        (((x as u64) * m) >> 32) as u32
    } else {
        x.checked_div(d).unwrap_or(0)
    }
}

/// Reciprocals for the adaptive counter rate: `1/(count+2)` in Q16.
/// The mixer's learning-rate shift with the probe channel's signed delta applied.
///
/// `exp3` bits 0-2 are a delta in `-3..=+3`, coded so that 0 and 4 mean "unchanged" -
/// the shipped value has to be reachable from an unset word *and* from the middle of the
/// sweep. A larger shift is a slower mixer.
#[inline]
fn mixer_lr_with(lr: u32, exp3: u16) -> u32 {
    let d: i32 = match exp3 & 7 {
        1 => -1,
        2 => -2,
        3 => -3,
        5 => 1,
        6 => 2,
        7 => 3,
        _ => 0,
    };
    (lr as i32 + d).clamp(4, 22) as u32
}

const ADAPT_RECIP: [i32; 16] = [
    32768, 21845, 16384, 13107, 10922, 9362, 8192, 7281, 6553, 5957, 5461, 5041, 4681, 4369, 4096,
    3855,
];

/// The counter layout, resolved once per model.
///
/// `new` fixes these flags for the whole block, so the bit loop asks this once per
/// bit (`predict`/`update`) instead of once per input (`p0`/`bump`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ctr {
    /// One 32-bit slot per context: counts, probability and StateMap index together.
    Pair,
    /// The plain 16-bit table, count-based or fixed shift.
    Tab,
    /// State counters, ISSE, eight-bit counters, the probe channel.
    Other,
}

/// Which table a counter slot lives in. `CmModel::new` fixes the mode for the whole
/// block, so `predict`/`update` pick a reader/writer once per bit (see `feed`/
/// `train`) instead of branching on the mode for every one of the 15 live inputs.
///
/// The generic path keeps `p0`/`bump`, which dispatch on the mode themselves, so a
/// model whose mode is not one of the two hot ones (`state`, `isse`, eight-bit
/// counters, the probe channel) takes exactly the code it took before.
trait SlotRead {
    fn read(m: &CmModel, idx: usize, g: usize) -> u32;
}

trait SlotWrite {
    /// Which writer this is, so `train` can send the merged-slot lane to a body written
    /// for it (`variant::V_TRAIN_*`) and leave every other writer on the generic one.
    const PAIR: bool = false;
    fn write(m: &mut CmModel, idx: usize, bit: u32, g: usize);
}

/// Merged pair slot (`exp` bits 4+6): the V20/V24/V25/V28 lanes and the `max`/`ultra`
/// candidates, i.e. the hot ratio-profile path.
struct PairRead;
struct PairWrite;

impl SlotRead for PairRead {
    #[inline(always)]
    fn read(m: &CmModel, idx: usize, g: usize) -> u32 {
        m.pair_mix(idx, g)
    }
}

impl SlotWrite for PairWrite {
    const PAIR: bool = true;
    #[inline(always)]
    fn write(m: &mut CmModel, idx: usize, bit: u32, g: usize) {
        m.bump_pair(idx, bit, g)
    }
}

/// Plain 16-bit counter table (`t`), count-based or fixed shift: the V11 apm lane
/// (`mid`'s primary candidate) and every legacy method byte.
struct TabRead;
struct TabWrite;

impl SlotRead for TabRead {
    #[inline(always)]
    fn read(m: &CmModel, idx: usize, _g: usize) -> u32 {
        let v = m.t[idx] as u32;
        if m.adaptive {
            4096 - (v >> 4)
        } else {
            (65535 - v) >> 4
        }
    }
}

impl SlotWrite for TabWrite {
    #[inline(always)]
    fn write(m: &mut CmModel, idx: usize, bit: u32, g: usize) {
        m.bump_tab(idx, bit, g)
    }
}

/// Everything else: state counters, ISSE, eight-bit counters, the probe channel.
struct GenericRead;
struct GenericWrite;

impl SlotRead for GenericRead {
    #[inline(always)]
    fn read(m: &CmModel, idx: usize, g: usize) -> u32 {
        m.p0(idx, g)
    }
}

impl SlotWrite for GenericWrite {
    #[inline(always)]
    fn write(m: &mut CmModel, idx: usize, bit: u32, g: usize) {
        m.bump(idx, bit, g)
    }
}

impl CmModel {
    /// Counts-pair update: increment the observed side, discount the opposite one
    /// once it is stale evidence (PAQ's rule, `exp2` bit 6) or once it fills the
    /// nibble (the shipped rule, every earlier method byte).
    #[inline]
    fn discount(&self, n0: u32, n1: u32, bit: u32) -> (u32, u32) {
        let (mut a, mut b) = (n0, n1);
        if bit == 1 {
            b = (b + 1).min(15);
            if self.discount_early {
                if a > 2 {
                    a = (a + 1) / 2;
                }
            } else if a >= 8 {
                a /= 2;
            }
        } else {
            a = (a + 1).min(15);
            if self.discount_early {
                if b > 2 {
                    b = (b + 1) / 2;
                }
            } else if b >= 8 {
                b /= 2;
            }
        }
        (a, b)
    }

    /// The table this model's counters live in.
    #[inline]
    fn ctr(&self) -> Ctr {
        if self.pair_mode {
            Ctr::Pair
        } else if !self.state_mode && self.exp2 & 0x400 == 0 {
            Ctr::Tab
        } else {
            Ctr::Other
        }
    }

    /// 12-bit P(1) held by counter `idx` of context group `g`.
    #[inline]
    fn p0(&self, idx: usize, g: usize) -> u32 {
        if self.pair_mode {
            return self.pair_mix(idx, g);
        }
        if self.isse {
            return self.isse_mix(idx, g).0;
        }
        if self.state_mode {
            return (self.sm[g * 256 + self.t_state[idx] as usize] >> 4) as u32;
        }
        if self.exp2 & 0x400 != 0 {
            return ((self.t8[idx] as u32) << 4).clamp(1, P_MAX - 1);
        }
        let v = self.t[idx] as u32;
        if self.adaptive {
            4096 - (v >> 4)
        } else {
            (65535 - v) >> 4
        }
    }

    /// 12-bit P(1) held by a slot of the dedicated long-context table (`exp4` bits 4/5).
    ///
    /// The slot layout is the one `t` uses on a count-based lane - `(4096 - p) << 4`
    /// with the visit count in the low nibble - so the read is the same expression the
    /// plain-table reader uses and a settled slot means the same thing on both.
    ///
    /// Under a finer layout (`exp4` bits 6-8) the slot is read out of `t_fine` instead:
    /// the average of the two counters when the layout is a pair, a 12-bit figure out of
    /// twenty bits when it is the deeper count, and a 16-bit `p0 >> 4` when it is the
    /// plain one. All three are clamped to the range every other input is fed in.
    #[inline]
    fn long_p(&self, idx: usize) -> u32 {
        match self.long_fine {
            1 => {
                let v = self.t_fine[idx];
                let lo = 4096 - ((v & 0xffff) >> 4);
                let hi = 4096 - ((v >> 16) & 0xfff);
                ((lo + hi) >> 1).clamp(1, P_MAX - 1)
            }
            2 | 4 => (4096 - (self.t_fine[idx] & 0xfff)).clamp(1, P_MAX - 1),
            3 => ((65535 - self.t_long[idx] as u32) >> 4).clamp(1, P_MAX - 1),
            _ => 4096 - ((self.t_long[idx] >> 4) as u32),
        }
    }

    /// Slots the dedicated table has, for the read's mask: whichever of the two the
    /// layout allocated.
    #[inline]
    fn long_mask(&self) -> usize {
        if self.long_fine == 0 || self.long_fine == 3 {
            self.t_long.len() - 1
        } else {
            self.t_fine.len() - 1
        }
    }

    /// The two ISSE inputs in stretch units, or zero when the mode is off.
    #[inline]
    fn isse_stretch(&self, idx: usize, g: usize) -> (i32, i32) {
        let p_tab = if self.adaptive {
            4096 - ((self.t[idx] as u32) >> 4)
        } else {
            (65535 - self.t[idx] as u32) >> 4
        };
        let p_st = (self.sm[g * 256 + self.t_state[idx] as usize] >> 4) as u32;
        (
            self.tb.stretch(p_tab.clamp(1, P_MAX - 1)),
            self.tb.stretch(p_st.clamp(1, P_MAX - 1)),
        )
    }

    /// Mixed estimate and the two stretched inputs it was built from.
    #[inline]
    fn isse_mix(&self, idx: usize, g: usize) -> (u32, i32, i32) {
        let (sp, ss) = self.isse_stretch(idx, g);
        let dot = ((self.w_isse[g * 2] as i64) * (sp as i64)
            + (self.w_isse[g * 2 + 1] as i64) * (ss as i64))
            >> 16;
        (self.tb.squash(dot as i32).clamp(1, P_MAX - 1), sp, ss)
    }

    /// The merged-slot blend (`exp` bit 6): both counters live in one 32-bit
    /// slot, so an input costs one random read, one hot StateMap read and one
    /// multiply. The learned per-group weight moves the StateMap's estimate
    /// towards the plain probability counter's in probability space, which costs
    /// no stretch/squash pair and measured no worse than the stretch-domain mix.
    #[inline]
    fn pair_mix(&self, idx: usize, g: usize) -> u32 {
        if ablate::on(ablate::PAIR) {
            let pr = (idx as u32 & 0xfff).clamp(1, P_MAX - 1);
            self.pred[g & (SM_GROUPS - 1)].set(pr);
            return pr;
        }
        let tight = variant::on(variant::V_TIGHT);
        let tn = self.t_pair.len();
        let sn = self.sm.len();
        let wn = self.w_isse.len();
        let slot = if tight {
            self.t_pair[idx & (tn - 1)]
        } else {
            self.t_pair[idx]
        };
        let p_tab = 4096 - (((slot & 0xFFFF) >> 4) as i32);
        let sm_slot = if tight {
            (g * 256 + (slot >> 16) as usize) & (sn - 1)
        } else {
            g * 256 + (slot >> 16) as usize
        };
        let sm_val = self.sm[sm_slot];
        if variant::on(variant::V_TRAIN_STASH) {
            // Hand the cell to `train`, which would otherwise read it a second time.
            self.sm_v[g & (SM_GROUPS - 1)].set(sm_val);
        }
        let p_st = (sm_val >> 4) as i32;
        let w = if tight {
            self.w_isse[(g * 2) & (wn - 1)]
        } else {
            self.w_isse[g * 2]
        };
        let pr = (p_st + (((p_tab - p_st) * w) >> 16)).clamp(1, P_MAX as i32 - 1) as u32;
        self.pred[g & (SM_GROUPS - 1)].set(pr);
        pr
    }

    /// Move counter `idx` of context group `g` towards the observed bit.
    ///
    /// One call per *bit* on the generic path; the bit loop uses `train::<W>`,
    /// which inlines one of the mode bodies below and never comes through here.
    #[inline]
    fn bump(&mut self, idx: usize, bit: u32, g: usize) {
        if self.pair_mode {
            return self.bump_pair(idx, bit, g);
        }
        if self.isse {
            // Train the mix on the estimate the mixer actually saw.
            let (pr, sp, ss) = self.isse_mix(idx, g);
            let err = ((bit as i32) << PROB_BITS) - pr as i32;
            for (i, s) in [sp, ss].into_iter().enumerate() {
                let w = &mut self.w_isse[g * 2 + i];
                *w = (*w + ((s * err) >> 14)).clamp(-(1 << 20), 1 << 20);
            }
        }
        if self.state_mode {
            return self.bump_state(idx, bit, g);
        }
        if self.exp2 & 0x400 != 0 {
            return self.bump_t8(idx, bit);
        }
        self.bump_tab(idx, bit, g);
    }

    /// Merged-slot update: the per-group weight, the StateMap and the probability
    /// counter all share one 32-bit slot.
    #[inline(always)]
    fn bump_pair(&mut self, idx: usize, bit: u32, g: usize) {
        if variant::on(variant::V_TIGHT) {
            return self.bump_pair_tight(idx, bit, g);
        }
        let slot = self.t_pair[idx];
        let low = (slot & 0xFFFF) as u32;
        let st = (slot >> 16) as usize;
        let p_tab = 4096 - ((low >> 4) as i32);
        let sm_slot = g * 256 + st;
        let p_st = (self.sm[sm_slot] >> 4) as i32;
        let w = self.w_isse[g * 2];
        // Exactly the value `predict` blended for this input a moment ago: `sm`,
        // `t_pair` and `w_isse[g*2]` are per-group, so no other input's update in
        // this bit can have moved it, and recomputing it cost a second `sm` read,
        // the same multiply and two clamps.
        let pr = self.pred[g & (SM_GROUPS - 1)].get() as i32;
        let err = ((bit as i32) << PROB_BITS) - pr;
        *self.w_isse.get_mut(g * 2).unwrap() =
            (w + (((p_tab - p_st) * err) >> 8)).clamp(-(1 << 16), 1 << 16);
        // StateMap towards the bit.
        let v = self.sm[sm_slot];
        let c = (v & 15) as usize;
        let target = if bit == 1 { 4096 } else { 0 };
        let np = (p_st + (((target - p_st) * self.adapt_recip[c]) >> 16)).clamp(1, 4095);
        let nc = if c < 15 { c + 1 } else { 15 } as u16;
        self.sm[sm_slot] = ((np as u16) << 4) | nc;
        // Probability counter towards the bit.
        let pc = (low >> 4) as i32;
        let cc = (low & 15) as usize;
        let target0 = if bit == 0 { 4096 } else { 0 };
        let npc = (pc + (((target0 - pc) * self.adapt_recip[cc]) >> 16)).clamp(1, 4095);
        let ncc = if cc < 15 { cc + 1 } else { 15 } as u32;
        // Counts pair: increment the observed side, discount the opposite.
        let (n0, n1) = self.discount((st >> 4) as u32, (st & 15) as u32, bit);
        self.t_pair[idx] = (((n0 << 4) | n1) << 16) | (((npc as u32) << 4) | ncc);
    }

    /// `bump_pair` with every index masked by the length of the table it indexes.
    ///
    /// `self.mask` *is* `t_pair.len() - 1`, but it is a struct field, so the optimiser
    /// cannot relate the two and every access keeps a bounds check with a panic branch
    /// behind it - a dozen of them per coded bit in `feed` and another dozen here. Written
    /// as `idx & (len - 1)` the comparison `idx <= len - 1 < len` is provable in the same
    /// function and the branch disappears. Neither mask can change a value: `self.mask` is
    /// exactly `len - 1`, `g * 256 + st` is at most 6655 of 8192 cells, and `g * 2` at most
    /// 50 of 64 weights.
    #[inline(always)]
    fn bump_pair_tight(&mut self, idx: usize, bit: u32, g: usize) {
        let tn = self.t_pair.len();
        let sn = self.sm.len();
        let wn = self.w_isse.len();
        let slot = self.t_pair[idx & (tn - 1)];
        let low = slot & 0xFFFF;
        let st = (slot >> 16) as usize;
        let p_tab = 4096 - ((low >> 4) as i32);
        let sm_slot = (g * 256 + st) & (sn - 1);
        let p_st = (self.sm[sm_slot] >> 4) as i32;
        let w = self.w_isse[(g * 2) & (wn - 1)];
        let pr = self.pred[g & (SM_GROUPS - 1)].get() as i32;
        let err = ((bit as i32) << PROB_BITS) - pr;
        self.w_isse[(g * 2) & (wn - 1)] =
            (w + (((p_tab - p_st) * err) >> 8)).clamp(-(1 << 16), 1 << 16);
        let v = self.sm[sm_slot];
        let c = (v & 15) as usize;
        let target = if bit == 1 { 4096 } else { 0 };
        let np = (p_st + (((target - p_st) * self.adapt_recip[c]) >> 16)).clamp(1, 4095);
        let nc = if c < 15 { c + 1 } else { 15 } as u16;
        self.sm[sm_slot] = ((np as u16) << 4) | nc;
        let pc = (low >> 4) as i32;
        let cc = (low & 15) as usize;
        let target0 = if bit == 0 { 4096 } else { 0 };
        let npc = (pc + (((target0 - pc) * self.adapt_recip[cc]) >> 16)).clamp(1, 4095);
        let ncc = if cc < 15 { cc + 1 } else { 15 } as u32;
        let (n0, n1) = self.discount((st >> 4) as u32, (st & 15) as u32, bit);
        self.t_pair[idx & (tn - 1)] = (((n0 << 4) | n1) << 16) | (((npc as u32) << 4) | ncc);
    }

    /// Count-pair update: a StateMap per context group, and the probability table kept
    /// alive as the ISSE mix's other input.
    #[inline]
    fn bump_state(&mut self, idx: usize, bit: u32, g: usize) {
        let st = self.t_state[idx] as usize;
        let slot = g * 256 + st;
        let v = self.sm[slot];
        let p = (v >> 4) as i32;
        let c = (v & 15) as usize;
        let target = if bit == 1 { 4096 } else { 0 };
        let np = (p + (((target - p) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
        let nc = if c < 15 { c + 1 } else { 15 } as u16;
        self.sm[slot] = ((np as u16) << 4) | nc;
        // Counts pair: increment the observed side, discount the opposite one
        // once it is stale evidence rather than fact.
        let (n0, n1) = self.discount((st >> 4) as u32, (st & 15) as u32, bit);
        self.t_state[idx] = ((n0 << 4) | n1) as u8;
        if self.isse {
            // Keep the probability table alive as the mix's other input.
            let v = self.t[idx];
            let p = (v >> 4) as i32;
            let c = (v & 15) as usize;
            let target = if bit == 0 { 4096 } else { 0 };
            let np = (p + (((target - p) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
            let nc = if c < 15 { c + 1 } else { 15 } as u16;
            self.t[idx] = ((np as u16) << 4) | nc;
        }
    }

    /// Eight-bit counter (`exp2 & 0x400`): half the footprint, a fixed shift.
    #[inline]
    fn bump_t8(&mut self, idx: usize, bit: u32) {
        let v = self.t8[idx] as i32;
        let target = if bit == 1 { 255 } else { 0 };
        self.t8[idx] = (v + ((target - v) >> self.shift8)).clamp(0, 255) as u8;
    }

    /// The 16-bit counter: count-based when `adaptive`, fixed shift otherwise.
    #[inline(always)]
    fn bump_tab(&mut self, idx: usize, bit: u32, _g: usize) {
        if self.adaptive {
            let v = self.t[idx];
            let p = (v >> 4) as i32;
            let c = (v & 15) as usize;
            let target = if bit == 0 { 4096 } else { 0 };
            let np = (p + (((target - p) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
            let nc = if c < 15 { c + 1 } else { 15 } as u16;
            self.t[idx] = ((np as u16) << 4) | nc;
        } else {
            let v = self.t[idx] as i32;
            let g: i32 = if bit == 0 { 65535 } else { 0 };
            self.t[idx] = (v + ((g - v) >> self.rate)) as u16;
        }
    }

    /// Count-based update of one slot of the dedicated long-context table:
    /// exactly `bump_tab`'s adaptive arm, on a table that is not the model's.
    ///
    /// The three finer layouts (`exp4` bits 6-8) are three different answers to "what
    /// does the fourth bit of the count buy": a second counter at a slower schedule
    /// (pair), a count that keeps going to 255 (deeper count), or four more bits of
    /// probability and no count at all (plain).
    #[inline]
    fn bump_long(&mut self, idx: usize, bit: u32) {
        // The slot holds `4096 - p`, so a zero bit is the move towards 4096.
        let target = if bit == 0 { 4096 } else { 0 };
        match self.long_fine {
            1 => {
                let v = self.t_fine[idx];
                let lo = (v & 0xffff) as i32;
                let p = lo >> 4;
                let c = (lo & 15) as usize;
                let np = (p + (((target - p) * self.adapt_recip[c]) >> 16)).clamp(1, 4095);
                let nc = if c < 15 { c + 1 } else { 15 } as u32;
                let p2 = ((v >> 16) & 0xfff) as i32;
                let slow = self.adapt_recip[(c + 4).min(15)];
                let np2 = (p2 + (((target - p2) * slow) >> 16)).clamp(1, 4095);
                self.t_fine[idx] = ((np2 as u32) << 16) | ((np as u32) << 4) | nc;
            }
            2 | 4 => {
                let v = self.t_fine[idx];
                let p = (v & 0xfff) as i32;
                let c = (v >> 12) as i32;
                // Layout 2 is `ADAPT_RECIP`'s schedule continued past fifteen; layout 4 is
                // the model's own, which is where every other counter of the lane reads.
                let sched = if self.long_fine == 4 {
                    c + self.long_rate_off
                } else {
                    c
                };
                let recip = LONG_RECIP[sched.clamp(0, 255) as usize];
                let np = (p + (((target - p) * recip) >> 16)).clamp(1, 4095);
                let nc = if c < 255 { c + 1 } else { 255 } as u32;
                self.t_fine[idx] = (nc << 12) | np as u32;
            }
            3 => {
                let v = self.t_long[idx] as i32;
                let g: i32 = if bit == 0 { 65535 } else { 0 };
                self.t_long[idx] = (v + ((g - v) >> self.rate)).clamp(0, 65535) as u16;
            }
            _ => {
                let v = self.t_long[idx];
                let p = (v >> 4) as i32;
                let c = (v & 15) as usize;
                // `ADAPT_RECIP`, not `adapt_recip`: this slot has never taken the model's
                // rate offset, and method 91's payloads are the format. Moving it here
                // moved every 91 archive by a few bytes - which the pin table caught.
                let np = (p + (((target - p) * ADAPT_RECIP[c]) >> 16)).clamp(1, 4095);
                let nc = if c < 15 { c + 1 } else { 15 } as u16;
                self.t_long[idx] = ((np as u16) << 4) | nc;
            }
        }
    }
}

// ------------------------------------------------------------- block codec

/// Map a parameter set onto the method byte that describes it.
fn method_for(p: &CmParams, filter: Option<u8>) -> u8 {
    match (p.model, filter.is_some()) {
        (Model::V1, false) => METHOD_CM,
        (Model::V1, true) => METHOD_CM_FILTERED,
        (Model::V2, false) => METHOD_CM_V2,
        (Model::V2, true) => METHOD_CM_V2_FILTERED,
        (Model::V3, false) => METHOD_CM_V3,
        (Model::V3, true) => METHOD_CM_V3_FILTERED,
        (Model::V4, false) => METHOD_CM_V4,
        (Model::V4, true) => METHOD_CM_V4_FILTERED,
        // V5 and later have no delta-filtered method byte: the filter paths stay
        // on V1-V4.
        (Model::V5, false) | (Model::V5, true) => METHOD_CM_TUNED_V5_ADAPT,
        (Model::V6, false) | (Model::V6, true) => METHOD_CM_WIDE_V5_ADAPT,
        (Model::V7, false) | (Model::V7, true) => METHOD_CM_WIDE_V7_ADAPT,
        (Model::V10, false) | (Model::V10, true) => METHOD_CM_RECORD_V10,
        (Model::V11, false) | (Model::V11, true) => METHOD_CM_TUNED_V11_APM,
        (Model::V14, false) | (Model::V14, true) => METHOD_CM_RECORD_V14_APM,
        (Model::V16, false) | (Model::V16, true) => METHOD_CM_RECORD_V16_APM,
        (Model::V17, false) | (Model::V17, true) => METHOD_CM_TUNED_V17_STATE,
        (Model::V20, false) | (Model::V20, true) => METHOD_CM_TUNED_V20_PAIR,
        (Model::V18, false) | (Model::V18, true) => METHOD_CM_WIDE_V18_STATE,
        (Model::V22, false) | (Model::V22, true) => METHOD_CM_WIDE_V22_STATE,
        (Model::V19, false) | (Model::V19, true) => METHOD_CM_RECORD_V19_STATE,
        (Model::V21, false) | (Model::V21, true) => METHOD_CM_DEEP_RECORD_V21,
        (Model::V23, false) | (Model::V23, true) => METHOD_CM_LINE_V23,
        (Model::V29, false) | (Model::V29, true) => METHOD_CM_LINE_PAIR,
        // V26 is probe-only: it exists to measure the depth switch, and the probe
        // channel is the only place its remaining switches can travel.
        (Model::V26, _) => METHOD_CM_EXPERIMENT,
        (Model::V28, _) => METHOD_CM_V27_INDIRECT,
    }
}

pub fn encode_block(data: &[u8], p: &CmParams) -> Vec<u8> {
    let method = method_for(p, None);
    // One writer for the `[method][uvar mem][stream]` header. The body used to be
    // inline here *and* in `encode_body`, which is how the shape check that keeps the
    // probe byte out (it carries three switch words ahead of the figure) came to live in
    // only one of the two: `encode_block` still emitted `[41][uvar mem][stream]`.
    encode_body(data, &encoder_params(method, p.mem_bits), method)
}

/// Encode with the tuned counters (method 8), no pre-filter.
///
/// `p` carries the memory size (the decoder needs the same table); the adaptation
/// rates come from `CmParams::tuned` and are implied by the method byte.
pub fn encode_tuned_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    // The model generation comes from the caller and picks the method byte, which
    // then fixes the rates: `encoder_params` reads the same table the decoder does.
    let method = match mem.model {
        Model::V1 => METHOD_CM_TUNED,
        Model::V2 => METHOD_CM_TUNED_V2,
        Model::V3 => METHOD_CM_TUNED_V3,
        Model::V4 => METHOD_CM_TUNED_V4,
        Model::V5 => METHOD_CM_TUNED_V5_ADAPT,
        Model::V6 => METHOD_CM_WIDE_V5_ADAPT,
        Model::V7 => METHOD_CM_WIDE_V7_ADAPT,
        Model::V10 => METHOD_CM_RECORD_V10,
        Model::V11 => METHOD_CM_TUNED_V11_APM,
        Model::V14 => METHOD_CM_RECORD_V14_APM,
        Model::V16 => METHOD_CM_RECORD_V16_APM,
        Model::V17 => METHOD_CM_TUNED_V17_STATE,
        Model::V20 => METHOD_CM_TUNED_V20_PAIR,
        Model::V18 => METHOD_CM_WIDE_V18_STATE,
        Model::V22 => METHOD_CM_WIDE_V22_STATE,
        Model::V19 => METHOD_CM_RECORD_V19_STATE,
        Model::V21 => METHOD_CM_DEEP_RECORD_V21,
        Model::V23 => METHOD_CM_LINE_V23,
        Model::V29 => METHOD_CM_LINE_PAIR,
        Model::V26 => METHOD_CM_EXPERIMENT,
        Model::V28 => METHOD_CM_V27_INDIRECT,
    };
    encode_body(data, &encoder_params(method, mem.mem_bits), method)
}

/// Encode with the slow-mixer rates (method 12).
///
/// Same body as [`encode_tuned_block`]; the difference is entirely in the fixed
/// adaptation rates, and the method byte is what tells the decoder which pair to
/// use, so the two variants cost one payload byte each and stay independent.
pub fn encode_slow_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let method = METHOD_CM_SLOW_V2;
    encode_body(data, &encoder_params(method, mem.mem_bits), method)
}

/// Encode with the wide counters (method 13): the current default candidate for
/// non-text blocks. Same body as [`encode_slow_block`]; the method byte carries
/// the constants.
pub fn encode_wide_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    // "Wide" is the rate set the method byte names, so the byte decides the body,
    // exactly as in `encode_tuned_block`.
    let method = match mem.model {
        Model::V3 => METHOD_CM_WIDE_V3,
        Model::V4 => METHOD_CM_WIDE_V4,
        Model::V5 | Model::V6 => METHOD_CM_WIDE_V5_ADAPT,
        Model::V7 => METHOD_CM_WIDE_V7_ADAPT,
        Model::V10 => METHOD_CM_RECORD_V10,
        _ => METHOD_CM_WIDE_V2,
    };
    encode_body(data, &encoder_params(method, mem.mem_bits), method)
}

/// Adaptive-counter parameters shared by methods 24/25: counts drive the rate, so
/// `rate` is irrelevant and only the mixer rate, the blend and the model matter.
fn adaptive_params(model: Model, mem: &CmParams) -> CmParams {
    let mut p = CmParams::max();
    p.model = model;
    p.adaptive = true;
    p.mixer_lr = 12;
    p.sse_weights = CmParams::BLEND;
    p.mem_bits = mem.mem_bits;
    p
}

/// Encode with adaptive counters: model V4 (method 24), the text path of
/// this codec.
pub fn encode_tuned_adapt_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_body(
        data,
        &adaptive_params(Model::V4, mem),
        METHOD_CM_TUNED_V4_ADAPT,
    )
}

/// Encode with adaptive counters: model V5 (method 28), the text path once the
/// stride contexts are in.
pub fn encode_tuned_v5_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_body(
        data,
        &adaptive_params(Model::V5, mem),
        METHOD_CM_TUNED_V5_ADAPT,
    )
}

/// Encode with adaptive counters: model V7 (method 30), the deep candidate.
pub fn encode_wide_v7_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_body(
        data,
        &adaptive_params(Model::V7, mem),
        METHOD_CM_WIDE_V7_ADAPT,
    )
}

/// Encode a binary block with the better of models V6 and V7.
///
/// Neither dominates: V7's deeper orders win on `kennedy.xls` (40 779 vs 44 913)
/// but lose on every other structured binary measured - `ooffice`
/// 2 208 343 vs 2 192 951, `mr` 2 263 457 vs 2 252 114, `osdb` 2 365 435 vs
/// 2 350 251, `x-ray` 3 721 729 vs 3 711 904 - because the extra 8-16 orders
/// dilute a shared 2^26 counter table. So the block picks one: a 64 KiB middle
/// window is encoded with both and the smaller full pass wins. The sample costs
/// 2 x 64 KiB of CM work instead of a second full pass.
///
/// Keep the smaller of two sample sizes, together with the candidate that produced it.
///
/// The tournament is a minimum over candidates measured on the *same* window, so a
/// candidate that wins has to become the threshold the next one is compared against.
/// The V16 arm used to set `choice` and leave `best` alone, which made the following
/// V21 check accept a sample size that was larger than the incumbent's.
fn keep_smallest(best: usize, choice: u8, size: usize, cand: u8) -> (usize, u8) {
    if size < best {
        (size, cand)
    } else {
        (best, choice)
    }
}

/// `stride_trial` additionally asks for the record models on a stride *found by trial*
/// when `detect_record` found none, and only judged from two disjoint windows. It is
/// what the ratio profiles buy: `detect_record` returns 0 on every corpus file, so the
/// three record contexts - worth 9.2 % on `kennedy.xls` - were unreachable in the
/// container without hand-set stride. The trial costs eight 64 KiB sample encodes.
pub fn encode_wide_best(
    data: &[u8],
    mem: &CmParams,
    stride_trial: bool,
    sse_trial: bool,
) -> Vec<u8> {
    // The final pass (or the two APM/SSE passes tried at `ultra`) is announced before
    // the sample tournament runs, so the meter's denominator covers the whole call.
    crate::archive::progress::work_plan(
        data.len() as u64
            * if sse_trial && data.len() > (64 << 10) {
                2
            } else {
                1
            },
    );
    const SAMPLE: usize = 64 << 10;
    // The record length is detected once, for the block, and reused by both the
    // sample and the full pass: a sample is too short to detect it reliably.
    let mut record = detect_record(data, 96 << 10);
    let mut choice = 6u8;
    if data.len() > SAMPLE {
        let mid = data.len() / 2;
        let start = (mid - SAMPLE / 4).min(data.len() - SAMPLE);
        let sample = &data[start..start + SAMPLE];
        let mut best = encode_wide_v6_apm_block(sample, mem).len();
        (best, choice) =
            keep_smallest(best, choice, encode_wide_v7_apm_block(sample, mem).len(), 7);
        // The state-counter variants were never in this tournament, and on a 4 MB
        // slice of `cargo.exe` V18 beats both apm candidates by 3.1 % (3.427
        // against 3.376 for V7-apm and 3.324 for V6-apm): the counter scheme is
        // worth more on binaries than the depth is, so both are asked now.
        if let Some(choice_state) = try_state_candidates(sample, mem, best) {
            best = choice_state.0;
            choice = choice_state.1;
        }
        // The stride a table actually has is a small integer, so when the detector
        // finds no fundamental period, try the plausible ones on this sample instead.
        // `detect_record` returns 0 on every corpus file, which left the record
        // contexts unreachable however well they measure (9.2 % on `kennedy.xls` at
        // its true stride of 13). Judged on two disjoint windows like V21 above, so a
        // stride that only fits the middle of the block cannot win.
        if record == 0 && stride_trial && data.len() >= (256 << 10) {
            let second_start = (data.len() / 4).min(data.len() - SAMPLE);
            let second = &data[second_start..second_start + SAMPLE];
            let incumbent = encode_choice(second, mem, choice, 0).len();
            for stride in [4usize, 6, 8, 13, 16, 32, 64, 128] {
                if stride + SAMPLE >= data.len() {
                    continue;
                }
                if encode_record_v21_with(sample, mem, stride).len() < best
                    && encode_record_v21_with(second, mem, stride).len() < incumbent
                {
                    record = stride;
                    choice = 21;
                    break;
                }
            }
        }
        if record > 0 {
            (best, choice) = keep_smallest(
                best,
                choice,
                encode_record_apm_with(sample, mem, record).len(),
                10,
            );
            // V16's warm-up, kept for the record blocks it wins. It has to displace
            // `best` as well as `choice`: leaving the size behind meant the V21 check
            // below compared against a threshold V16 had already beaten, so a candidate
            // that measured *larger* on this window than the incumbent could replace it.
            (best, choice) = keep_smallest(
                best,
                choice,
                encode_record_v16_apm_with(sample, mem, record).len(),
                16,
            );
            // V21: V7's depth plus the same record contexts. Measured on
            // `kennedy.xls` at 2^26 with the true stride 13: 19,404 bytes against
            // 22,488 for V19 and 21,198 for the wide lane this tournament used to
            // pick. It has to win twice, though: on `ptt5` the 64 KiB window above
            // prefers V21 (27,448 against 27,224) while the whole 513 KB block
            // prefers the incumbent (27,695 against 29,535), so a single window is
            // not evidence enough for this candidate. A second, disjoint window
            // decides - the model has to beat the winner on both.
            if encode_record_v21_with(sample, mem, record).len() < best {
                let second_start = (data.len() / 4).min(data.len() - SAMPLE.min(data.len()));
                let second = &data[second_start..second_start + SAMPLE];
                let incumbent = encode_choice(second, mem, choice, record).len();
                if encode_record_v21_with(second, mem, record).len() < incumbent {
                    choice = 21;
                }
            }
        }
        // The APM/SSE rate ([`METHOD_CM_WIDE_V6_APM7`]) is the one constant the sample
        // tournament above cannot price: a 64 KiB window under-reads it, and the corpus it
        // is worth 0.08 % on is 10 MB. So the tournament is left exactly as it was - not one
        // of its comparisons moves - and the constant is decided on the *whole block*
        // instead, by the rule every candidate in this file is compared by: code both, keep
        // the smaller. A tie keeps 36, so a block keeps the payload it had.
        //
        // `sse_trial` is the profile flag for that second pass: `ultra` passes it, `max` and
        // `mid` do not, and neither can then write 102 at all - which is what keeps a `max`
        // archive byte-identical across this change rather than merely no larger.
        if sse_trial && choice == 6 {
            let six = encode_wide_v6_apm_block(data, mem);
            let seven = encode_wide_v6_apm7_block(data, mem);
            return if seven.len() < six.len() { seven } else { six };
        }
    }
    encode_choice(data, mem, choice, record)
}

/// Ask the state-counter candidates on a sample.
///
/// Returns `(best_size, choice)` when one of them beats `best`, so the caller can
/// keep the same "smallest sample wins" rule as the apm candidates. V18 is V6's
/// contexts on state counters, V22 is V7's nine orders on the same counters.
fn try_state_candidates(data: &[u8], mem: &CmParams, best: usize) -> Option<(usize, u8)> {
    let mut best = best;
    let mut choice = None;
    let v18 = encode_wide_v18_state_block(data, mem).len();
    if v18 < best {
        best = v18;
        choice = Some(18u8);
    }
    let v22 = encode_wide_v22_state_block(data, mem).len();
    if v22 < best {
        best = v22;
        choice = Some(22u8);
    }
    choice.map(|c| (best, c))
}

/// Encode with the candidate the sample tournament picked.
fn encode_choice(data: &[u8], mem: &CmParams, choice: u8, record: usize) -> Vec<u8> {
    match choice {
        7 => encode_wide_v7_apm_block(data, mem),
        10 => encode_record_apm_with(data, mem, record),
        16 => encode_record_v16_apm_with(data, mem, record),
        21 => encode_record_v21_with(data, mem, record),
        18 => encode_wide_v18_state_block(data, mem),
        22 => encode_wide_v22_state_block(data, mem),
        _ => encode_wide_v6_apm_block(data, mem),
    }
}

/// Encode with adaptive counters: model V6 (method 29), the binary candidate.
pub fn encode_wide_v5_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_body(
        data,
        &adaptive_params(Model::V6, mem),
        METHOD_CM_WIDE_V5_ADAPT,
    )
}

/// Encode with adaptive counters: model V2 (method 25), the binary candidate of
/// this codec.
pub fn encode_wide_adapt_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    encode_body(
        data,
        &adaptive_params(Model::V2, mem),
        METHOD_CM_WIDE_V2_ADAPT,
    )
}

/// Encode with the text-tuned rates, model V4 and the blended SSE tail
/// (method 22): the text path before adaptive counters.
pub fn encode_tuned_blend_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = CmParams::tuned();
    p.mem_bits = mem.mem_bits;
    p.model = Model::V4;
    p.sse_weights = CmParams::BLEND;
    encode_body(data, &p, METHOD_CM_TUNED_V4_BLEND)
}

/// Encode with the wide rates, model V2 and the blended SSE tail (method 23): the
/// binary candidate of this codec.
pub fn encode_wide_blend_block(data: &[u8], mem: &CmParams) -> Vec<u8> {
    let mut p = CmParams::wide();
    p.mem_bits = mem.mem_bits;
    p.sse_weights = CmParams::BLEND;
    encode_body(data, &p, METHOD_CM_WIDE_V2_BLEND)
}

/// Shared body of the fixed-parameter encoders: a stored block for tiny inputs,
/// otherwise the method byte, the declared memory and the range-coded stream.
fn encode_body(data: &[u8], p: &CmParams, method: u8) -> Vec<u8> {
    // `encode_body` writes `[method][uvar mem][stream]`. The probe byte is the one
    // method whose header is not that shape - it carries three switch words ahead of the
    // figure - and `method_for` maps model V26 onto it, so `encode_block` or
    // `encode_tuned_block` with a V26 parameter set wrote a header whose switch words the
    // reader parsed out of this figure and the first stream bytes: a payload nothing
    // could read, from a public entry point. `encode_experiment3` is the writer for it.
    assert_ne!(
        method, METHOD_CM_EXPERIMENT,
        "the probe lane writes its own header: use `encode_experiment3`"
    );
    // The payload declares `decoder_mem_bytes(p)` and the decoder recovers the table
    // size from that figure, clamped to 16..=27 - or 16..=28 for method 96, the one id
    // that may name the wider table. Encoding above the ceiling therefore used to build
    // a larger model than the one the decoder could reconstruct, and the payload did not
    // round-trip (found by probing `kennedy.xls` at 2^28, which reported MISMATCH).
    // Clamping here, to the *method's* ceiling, keeps the declaration and the model in
    // step for both.
    let mut within = *p;
    within.mem_bits = within.mem_bits.clamp(16, mem_ceiling_for_method(method));
    let p = &within;
    if data.len() < 32 {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(method);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    let body_start = out.len();
    encode_stream(data, p, &mut out);
    if out.len() - body_start >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(crate::lz::METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Append the range-coded body to `out`. Split out of [`encode_body`] so a method
/// can carry extra header fields (the record length of V10) before the stream.
fn encode_stream(data: &[u8], p: &CmParams, out: &mut Vec<u8>) {
    // Reading the meter once per pass keeps the hot loop to one predictable `Option`
    // branch per KiB when progress is on, and one branch when it is off.
    let meter = crate::archive::progress::current_meter();
    let mut m = CmModel::new(p);
    let mut rc = RangeEncoder::new(out);
    for pos in 0..data.len() {
        m.new_byte(data, pos);
        let byte = data[pos];
        for j in (0..8).rev() {
            let bit = ((byte >> j) & 1) as u32;
            let p1 = m.predict();
            if !ablate::on(ablate::RC) {
                rc.encode_bit_prob(P_MAX - p1, bit);
            }
            m.update(bit);
        }
        if pos & 1023 == 1023 {
            if let Some(meter) = &meter {
                meter.tick(1024);
            }
        }
    }
    rc.finish();
}

/// Encode with a pre-filter applied (the filter is undone by the decoder).
pub fn encode_filtered_block(data: &[u8], p: &CmParams, filter: u8) -> Vec<u8> {
    assert!(
        !matches!(p.model, Model::V5 | Model::V6 | Model::V7)
            || filter == crate::filters::FILTER_NONE,
        "models V5/V6 have no filtered method byte"
    );
    if filter == crate::filters::FILTER_NONE {
        return encode_block(data, p);
    }
    let filtered = crate::filters::encode(filter, data);
    let method = method_for(p, Some(filter));
    // Only the four filtered bytes carry `[filter id]` between the method byte and the
    // memory figure. Every other model maps onto a byte with a *different* header -
    // V26/V28 land on the probe and indirect lanes, whose next three fields are the
    // switch words - so writing this filter byte under them produced a payload whose own
    // decoder read the filter id as `exp` and the table size as `exp2` and refused it.
    assert!(
        matches!(
            method,
            METHOD_CM_FILTERED
                | METHOD_CM_V2_FILTERED
                | METHOD_CM_V3_FILTERED
                | METHOD_CM_V4_FILTERED
        ),
        "model {:?} has no filtered method byte: `method_for` picked {method}, which does not \
         carry a filter id",
        p.model
    );
    // The byte names the rates, so the body is coded with the byte's own record.
    let p = &encoder_params(method, p.mem_bits);
    let mut out = Vec::with_capacity(filtered.len() / 3 + 32);
    out.push(method);
    out.push(filter);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    let body_start = out.len();
    let meter = crate::archive::progress::current_meter();
    {
        let mut m = CmModel::new(p);
        let mut rc = RangeEncoder::new(&mut out);
        for pos in 0..filtered.len() {
            m.new_byte(&filtered, pos);
            let byte = filtered[pos];
            for j in (0..8).rev() {
                let bit = ((byte >> j) & 1) as u32;
                let p1 = m.predict();
                rc.encode_bit_prob(P_MAX - p1, bit);
                m.update(bit);
            }
            if pos & 1023 == 1023 {
                if let Some(meter) = &meter {
                    meter.tick(1024);
                }
            }
        }
        rc.finish();
    }
    if out.len() - body_start >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(crate::lz::METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

pub fn decode_block(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    p: &CmParams,
) -> Result<()> {
    let start = out.len();
    let res = decode_inner(payload, out, expected_len, p);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

/// The model generation a method byte names.
///
/// Shared with the encoders for the same reason [`params_for_method`] is: the byte
/// is the whole description, so nothing about the payload may come from the caller.
fn model_for_method(method: u8) -> Result<Model> {
    Ok(match method {
        METHOD_CM | METHOD_CM_FILTERED | METHOD_CM_DICT | METHOD_CM_TUNED => Model::V1,
        METHOD_CM_V2
        | METHOD_CM_V2_FILTERED
        | METHOD_CM_TUNED_V2
        | METHOD_CM_SLOW_V2
        | METHOD_CM_WIDE_V2 => Model::V2,
        METHOD_CM_V3 | METHOD_CM_V3_FILTERED | METHOD_CM_TUNED_V3 | METHOD_CM_WIDE_V3 => Model::V3,
        METHOD_CM_V4 | METHOD_CM_V4_FILTERED | METHOD_CM_TUNED_V4 | METHOD_CM_WIDE_V4 => Model::V4,
        METHOD_CM_TUNED_V4_BLEND => Model::V4,
        METHOD_CM_WIDE_V2_BLEND => Model::V2,
        METHOD_CM_TUNED_V4_ADAPT => Model::V4,
        METHOD_CM_WIDE_V2_ADAPT => Model::V2,
        METHOD_CM_TUNED_V5_ADAPT => Model::V5,
        METHOD_CM_WIDE_V5_ADAPT => Model::V6,
        METHOD_CM_WIDE_V7_ADAPT => Model::V7,
        METHOD_CM_RECORD_V10 => Model::V10,
        METHOD_CM_TUNED_V5_APM => Model::V5,
        METHOD_CM_RECORD_V10_APM => Model::V10,
        METHOD_CM_WIDE_V6_APM => Model::V6,
        METHOD_CM_WIDE_V6_APM7 => Model::V6,
        METHOD_CM_WIDE_V7_APM => Model::V7,
        METHOD_CM_TUNED_V11_APM => Model::V11,
        METHOD_CM_RECORD_V14_APM => Model::V14,
        METHOD_CM_RECORD_V16_APM => Model::V16,
        METHOD_CM_TUNED_V17_STATE => Model::V17,
        METHOD_CM_TUNED_V20_PAIR => Model::V20,
        METHOD_CM_DICT_PAIR => Model::V20,
        METHOD_CM_TUNED_V24_STATE_PAIR => Model::V11,
        METHOD_CM_TUNED_V20_PAIR_BM => Model::V20,
        METHOD_CM_TUNED_V25_STATE_PAIR => Model::V11,
        METHOD_CM_TUNED_V25_PAIR_BM_STATE => Model::V11,
        METHOD_CM_TUNED_V25_LINE => Model::V23,
        METHOD_CM_SECOND_LAYER | METHOD_CM_SECOND_LAYER_BM => Model::V11,
        METHOD_CM_PAIR_LAYER | METHOD_CM_PAIR_LAYER_BM => Model::V20,
        METHOD_CM_LINE_LAYER | METHOD_CM_LINE_LAYER_BM => Model::V23,
        METHOD_CM_V27_INDIRECT => Model::V28,
        METHOD_CM_LINE_IND => Model::V23,
        METHOD_CM_LINE_PAIR | METHOD_CM_LINE_TS | METHOD_CM_LINE_PAIR_MM => Model::V29,
        METHOD_CM_LINE_TS_LANE | METHOD_CM_LINE_TS_TPL => Model::V29,
        METHOD_CM_LINE_COL | METHOD_CM_LINE_COL_MM | METHOD_CM_LINE_COL_MM_WIDE => Model::V29,
        METHOD_CM_LINE_COL_MM_WIDE_LR | METHOD_CM_LINE_COL_TS => Model::V29,
        METHOD_CM_LINE_COL_MM_WIDE_LONG
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE
        | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
        | METHOD_CM_COL_TS
        | METHOD_CM_JSON_KEYS => Model::V29,
        METHOD_CM_LINE_PAIR_BM_BUCKET | METHOD_CM_LINE_PAIR_BUCKET => Model::V29,
        METHOD_CM_LINE_COL_LAYER_BUCKET => Model::V29,
        METHOD_CM_SECOND_LAYER_BM_MM => Model::V11,
        METHOD_CM_COLUMN => Model::V23,
        METHOD_CM_TUNED_V24_PAIR_BM => Model::V11,
        METHOD_CM_WIDE_V18_STATE => Model::V18,
        METHOD_CM_WIDE_V22_STATE => Model::V22,
        METHOD_CM_RECORD_V19_STATE => Model::V19,
        METHOD_CM_DEEP_RECORD_V21 => Model::V21,
        METHOD_CM_LINE_V23 => Model::V23,
        METHOD_CM_EXPERIMENT => Model::V11,
        _ => return Err(Error::Corrupt("unknown cm method byte")),
    })
}

/// The parameter record a method byte *names*, with nothing read from the payload.
///
/// This is the single table that decides how a payload decodes, and the encoders
/// share it: a method byte is the whole parameter set for every lane that does not
/// carry rates of its own, so an encoder that builds its body from a different
/// `CmParams` than the decoder derives from the byte it wrote produces a payload
/// nothing can read. That is not hypothetical - `encode_block` labelled its output
/// from the *model* alone, so `encode_block(data, &wide())` wrote method 9 (which
/// means rate 4 / mixer_lr 14) around a body coded at rate 5 / mixer_lr 10.
///
/// The fields a payload *does* carry - the table size, the record length, the
/// feature words, the model generation - are applied by the caller after this.
fn params_for_method_inner(method: u8) -> Option<CmParams> {
    let tuned_method = matches!(
        method,
        METHOD_CM_TUNED | METHOD_CM_TUNED_V2 | METHOD_CM_TUNED_V3 | METHOD_CM_TUNED_V4
    );
    // The blended methods fix both their rates and their SSE weights.
    let blend_method = matches!(method, METHOD_CM_TUNED_V4_BLEND | METHOD_CM_WIDE_V2_BLEND);
    // The adaptive methods fix the counter scheme, the mixer rate and the blend.
    let adapt_method = matches!(
        method,
        METHOD_CM_TUNED_V4_ADAPT
            | METHOD_CM_WIDE_V2_ADAPT
            | METHOD_CM_TUNED_V5_ADAPT
            | METHOD_CM_WIDE_V5_ADAPT
            | METHOD_CM_WIDE_V7_ADAPT
            | METHOD_CM_RECORD_V10
            | METHOD_CM_TUNED_V5_APM
            | METHOD_CM_RECORD_V10_APM
            | METHOD_CM_WIDE_V6_APM
            | METHOD_CM_WIDE_V6_APM7
            | METHOD_CM_WIDE_V7_APM
            | METHOD_CM_TUNED_V11_APM
            | METHOD_CM_RECORD_V14_APM
            | METHOD_CM_RECORD_V16_APM
            | METHOD_CM_TUNED_V17_STATE
            | METHOD_CM_TUNED_V20_PAIR
            | METHOD_CM_WIDE_V18_STATE
            | METHOD_CM_WIDE_V22_STATE
            | METHOD_CM_RECORD_V19_STATE
            | METHOD_CM_DEEP_RECORD_V21
            | METHOD_CM_LINE_V23
            | METHOD_CM_TUNED_V24_STATE_PAIR
            | METHOD_CM_TUNED_V20_PAIR_BM
            | METHOD_CM_TUNED_V24_PAIR_BM
            | METHOD_CM_TUNED_V25_STATE_PAIR
            | METHOD_CM_TUNED_V25_PAIR_BM_STATE
            | METHOD_CM_TUNED_V25_LINE
            | METHOD_CM_SECOND_LAYER
            | METHOD_CM_SECOND_LAYER_BM
            | METHOD_CM_PAIR_LAYER
            | METHOD_CM_PAIR_LAYER_BM
            | METHOD_CM_LINE_LAYER
            | METHOD_CM_LINE_LAYER_BM
            | METHOD_CM_V27_INDIRECT
            | METHOD_CM_LINE_IND
            | METHOD_CM_COLUMN
            | METHOD_CM_LINE_PAIR
            | METHOD_CM_LINE_TS
            | METHOD_CM_LINE_TS_LANE
            | METHOD_CM_LINE_TS_TPL
            | METHOD_CM_LINE_PAIR_MM
            | METHOD_CM_SECOND_LAYER_BM_MM
            | METHOD_CM_LINE_COL
            | METHOD_CM_LINE_COL_MM
            | METHOD_CM_LINE_COL_TS
            | METHOD_CM_COL_TS
            | METHOD_CM_JSON_KEYS
            | METHOD_CM_LINE_COL_MM_WIDE
            | METHOD_CM_LINE_COL_MM_WIDE_LR
            | METHOD_CM_LINE_COL_LAYER_BUCKET
            | METHOD_CM_LINE_COL_MM_WIDE_LONG
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
            | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE
            | METHOD_CM_LINE_PAIR_BM_BUCKET
            | METHOD_CM_LINE_PAIR_BUCKET
            | METHOD_CM_EXPERIMENT
            | METHOD_CM_DICT_PAIR
    );
    let slow_method = method == METHOD_CM_SLOW_V2;
    let wide_method = matches!(
        method,
        METHOD_CM_WIDE_V2 | METHOD_CM_WIDE_V3 | METHOD_CM_WIDE_V4
    );
    // The tuned methods (8/11) fix their own adaptation rates: the counters have
    // to evolve identically on both sides, so those parameters travel in the
    // method byte rather than in the caller.
    if adapt_method {
        let mut t = CmParams::max();
        t.adaptive = true;
        t.sharp_apm = matches!(
            method,
            METHOD_CM_TUNED_V5_APM
                | METHOD_CM_RECORD_V10_APM
                | METHOD_CM_WIDE_V6_APM
                | METHOD_CM_WIDE_V6_APM7
                | METHOD_CM_WIDE_V7_APM
                | METHOD_CM_TUNED_V11_APM
                | METHOD_CM_RECORD_V14_APM
                | METHOD_CM_RECORD_V16_APM
                | METHOD_CM_TUNED_V17_STATE
                | METHOD_CM_TUNED_V20_PAIR
                | METHOD_CM_WIDE_V18_STATE
                | METHOD_CM_WIDE_V22_STATE
                | METHOD_CM_RECORD_V19_STATE
                | METHOD_CM_DEEP_RECORD_V21
                | METHOD_CM_LINE_V23
                | METHOD_CM_TUNED_V24_STATE_PAIR
                | METHOD_CM_TUNED_V20_PAIR_BM
                | METHOD_CM_TUNED_V24_PAIR_BM
                | METHOD_CM_TUNED_V25_STATE_PAIR
                | METHOD_CM_TUNED_V25_PAIR_BM_STATE
                | METHOD_CM_TUNED_V25_LINE
                | METHOD_CM_SECOND_LAYER
                | METHOD_CM_SECOND_LAYER_BM
                | METHOD_CM_LINE_LAYER_BM
                | METHOD_CM_PAIR_LAYER
                | METHOD_CM_PAIR_LAYER_BM
                | METHOD_CM_LINE_LAYER
                | METHOD_CM_V27_INDIRECT
                | METHOD_CM_LINE_IND
                | METHOD_CM_COLUMN
                | METHOD_CM_LINE_PAIR
                | METHOD_CM_LINE_TS
                | METHOD_CM_LINE_TS_LANE
                | METHOD_CM_LINE_TS_TPL
                | METHOD_CM_LINE_PAIR_MM
                | METHOD_CM_SECOND_LAYER_BM_MM
                | METHOD_CM_LINE_COL
                | METHOD_CM_LINE_COL_MM
                | METHOD_CM_LINE_COL_TS
                | METHOD_CM_COL_TS
                | METHOD_CM_JSON_KEYS
                | METHOD_CM_LINE_COL_MM_WIDE
                | METHOD_CM_LINE_COL_MM_WIDE_LR
                | METHOD_CM_LINE_COL_LAYER_BUCKET
                | METHOD_CM_LINE_COL_MM_WIDE_LONG
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
                | METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE
                | METHOD_CM_LINE_PAIR_BM_BUCKET
                | METHOD_CM_LINE_PAIR_BUCKET
                | METHOD_CM_EXPERIMENT
                | METHOD_CM_DICT_PAIR
        );
        t.mixer_lr = 12;
        t.sse_weights = CmParams::BLEND;
        // The one adaptation constant a shipped id other than 36 sets (see
        // `METHOD_CM_WIDE_V6_APM7`). Every other id keeps the 6 its sweep gave it.
        if method == METHOD_CM_WIDE_V6_APM7 {
            t.apm_rate = 7;
        }
        Some(t)
    } else if blend_method {
        let mut t = if method == METHOD_CM_TUNED_V4_BLEND {
            CmParams::tuned()
        } else {
            CmParams::wide()
        };
        t.sse_weights = CmParams::BLEND;
        Some(t)
    } else if tuned_method {
        Some(CmParams::tuned())
    } else if slow_method {
        Some(CmParams::slow())
    } else if wide_method {
        let t = CmParams::wide();
        Some(t)
    } else if matches!(
        method,
        METHOD_CM_V3 | METHOD_CM_V3_FILTERED | METHOD_CM_V4 | METHOD_CM_V4_FILTERED
    ) {
        // Fixed default pair, like the other fixed-rate methods: the method byte
        // is the whole parameter set.
        let t = CmParams::max();
        Some(t)
    } else if matches!(
        method,
        METHOD_CM | METHOD_CM_FILTERED | METHOD_CM_DICT | METHOD_CM_V2 | METHOD_CM_V2_FILTERED
    ) {
        // The 1.0 methods. They were the *only* CM path a 1.0 build wrote, and that
        // build encoded and decoded them with `CmParams::max()`: the counter rate, the
        // mixer rate and the SSE weights are part of the decoder's adaptation, and the
        // payload does not carry them. Falling through to the caller's parameters meant
        // a 1.0 archive decoded with the container's current default (`wide()`, rate 5
        // and mixer_lr 10) instead of the rate 4 / mixer_lr 14 it was written with -
        // every probability different, the right number of wrong bytes, and `Ok`.
        // Freezing them here is what makes the "a 1.5 reader reads 1.0 archives" claim
        // in the format definition §2.1 true.
        let t = CmParams::max();
        Some(t)
    } else {
        None
    }
}

/// The parameter record a method byte names, with the one schedule that travels in the
/// byte rather than in the payload applied to it (method 88).
///
/// The split exists so the schedule is applied on *every* return path of the branch
/// ladder above instead of on the one path a lane happens to take today - the same
/// reasoning `apply_lr_ctx_sched` itself exists for.
fn params_for_method(method: u8) -> Option<CmParams> {
    let mut p = params_for_method_inner(method)?;
    apply_lr_ctx_sched(
        &mut p,
        matches!(
            method,
            METHOD_CM_LINE_COL_MM_WIDE_LR | METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28
        ),
    );
    Some(p)
}

/// The parameters a payload of `method` has to be *coded* with.
///
/// The mirror of what [`decode_inner`] derives: the method byte fixes the rates, the
/// model and the table size, and nothing about them may come from the caller. The
/// legacy entry points used to build their body from the `CmParams` they were given
/// and then label it with a byte chosen from the model alone, so
/// `encode_block(data, &wide())` wrote method 9 - "rate 4, mixer_lr 14" - around a
/// body coded at rate 5 / mixer_lr 10. Nothing could read that, including this
/// decoder. Taking the parameters from the byte makes the pair consistent by
/// construction, whatever the caller passes.
fn encoder_params(method: u8, mem_bits: u32) -> CmParams {
    let mut p = params_for_method(method).unwrap_or_else(CmParams::max);
    if let Ok(model) = model_for_method(method) {
        p.model = model;
    }
    p.mem_bits = mem_bits;
    p
}

fn decode_inner(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    p: &CmParams,
) -> Result<()> {
    let mut hpos = 0usize;
    let method = *payload.first().ok_or(Error::Truncated)?;
    hpos += 1;
    if method == crate::lz::METHOD_STORED {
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
    let filtered = matches!(
        method,
        METHOD_CM_FILTERED | METHOD_CM_V2_FILTERED | METHOD_CM_V3_FILTERED | METHOD_CM_V4_FILTERED
    );
    let decoded_model = model_for_method(method)?;
    let mut params = match params_for_method(method) {
        Some(t) => t,
        None => *p,
    };
    params.model = decoded_model;
    let p = &params;
    let filter = if filtered {
        let f = *payload.get(hpos).ok_or(Error::Truncated)?;
        hpos += 1;
        if !crate::filters::is_in_place(f) {
            return Err(Error::Corrupt("unknown filter id"));
        }
        f
    } else {
        crate::filters::FILTER_NONE
    };
    // The probe method carries its switches in the payload, ahead of the table size.
    let exp = if method == METHOD_CM_EXPERIMENT {
        crate::varint::read_varint(payload, &mut hpos)?
    } else {
        0
    };
    // The probe channel grew a second switch word when `exp` ran out of bits
    // (second mixer layer, two SSE stages, V26's depth): same method byte, same
    // probe-only rule, nothing in an archive emits it.
    let exp2 = if method == METHOD_CM_EXPERIMENT {
        crate::varint::read_varint(payload, &mut hpos)?
    } else {
        0
    };
    // And a third when `exp2` filled up as well. Carried and validated, no bit
    // assigned yet; `encode_experiment` writes it as zero.
    let exp3 = if method == METHOD_CM_EXPERIMENT {
        crate::varint::read_varint(payload, &mut hpos)?
    } else {
        0
    };
    // And a fourth when the long-context family needed its own word, marked by bit 15
    // of `exp3` (which every earlier writer masked off, so an older three-word payload
    // cannot be misread as carrying one).
    let exp4 = if method == METHOD_CM_EXPERIMENT && exp3 & EXP3_HAS_EXP4 as u64 != 0 {
        crate::varint::read_varint(payload, &mut hpos)?
    } else {
        0
    };
    let declared_mem = crate::varint::read_varint(payload, &mut hpos)?;
    // The declared decoder memory *is* the counter-table size, so the payload is
    // self-describing: the decoder derives `mem_bits` from it instead of trusting
    // whatever the caller passed. Payloads written by our encoder declare exactly
    // what they used, so this changes no existing archive; a hand-built payload
    // with a bogus figure is clamped rather than believed (the format wants
    // the figure in the stream, and a decoder that ignores it cannot honour it).
    // `decoder_mem_bytes` models the shipped lanes; the probe method changes the
    // match-table size with its own switches, so it declares the table size itself.
    let mem_bits = if method == METHOD_CM_EXPERIMENT {
        // 2^27 is `ultra`'s table size, so the ceiling has to admit it: the probe
        // must be able to measure the geometry that actually ships.
        if declared_mem > 27 {
            return Err(Error::Corrupt("experimental table size out of range"));
        }
        declared_mem as u32
    } else {
        mem_bits_from_declared_up_to(
            declared_mem,
            decoded_model,
            method_big_match(method),
            extra_table_bytes(method_exp4(method), method_x86b(method)),
            mem_ceiling_for_method(method),
        )
    };
    // The record length is part of the model, so it sits in the payload ahead of
    // the stream: the decoder cannot detect what it has not decoded yet.
    let record = if matches!(
        method,
        METHOD_CM_RECORD_V10
            | METHOD_CM_RECORD_V10_APM
            | METHOD_CM_RECORD_V14_APM
            | METHOD_CM_RECORD_V16_APM
            | METHOD_CM_RECORD_V19_STATE
            | METHOD_CM_DEEP_RECORD_V21
    ) {
        crate::varint::read_varint(payload, &mut hpos)? as usize
    } else {
        0
    };
    if record > RECORD_MAX {
        return Err(Error::Corrupt("record length out of range"));
    }
    let column_len = if method == METHOD_CM_COLUMN {
        crate::varint::read_varint(payload, &mut hpos)? as usize
    } else {
        0
    };
    // The timestamp lane carries the same shape of extra state: the transformed body's
    // length (the block's own length cannot recover it) and the block's first timestamp.
    let (delta_len, first_ms) = if method == METHOD_CM_LINE_TS {
        let len = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let first = crate::varint::read_varint(payload, &mut hpos)?;
        (len, first)
    } else {
        (0, 0)
    };
    // The delta lane (90) carries three figures the transformed bytes cannot supply: the
    // line count (one plane is that many bytes long), the first timestamp, and the width
    // of one delta field. Its stream's length follows from the block's, so unlike 79 it
    // does not travel.
    let tsl = if method == METHOD_CM_LINE_TS_LANE {
        let lines = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let first = crate::varint::read_varint(payload, &mut hpos)?;
        let width = crate::varint::read_varint(payload, &mut hpos)? as usize;
        Some((lines, first, width, 0usize))
    } else if method == METHOD_CM_LINE_TS_TPL {
        // Method 93 carries one figure more than 90: the template stream's length, because
        // the delta planes are what is left of the coded stream and the two halves have to
        // be split apart before either inverse can run.
        let lines = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let first = crate::varint::read_varint(payload, &mut hpos)?;
        let width = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let g = crate::varint::read_varint(payload, &mut hpos)? as usize;
        Some((lines, first, width, g))
    } else {
        None
    };
    // The record-date lane (87) carries the same shape of extra state - the transformed
    // body's length, the block's first timestamp in seconds - plus the two facts the
    // inverse cannot derive from the transformed bytes: where the date was in the line and
    // how many bytes at the head of the block were copied verbatim.
    let rdate = if method == METHOD_CM_LINE_COL_TS {
        let len = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let first = crate::varint::read_varint(payload, &mut hpos)?;
        let off = crate::varint::read_varint(payload, &mut hpos)? as usize;
        Some((
            crate::recdate::Layout {
                off,
                dated: 0,
                literal: 0,
                first,
            },
            len,
        ))
    } else {
        None
    };
    // The columnar dated-table lane (95) carries the same shape of extra state - the body's
    // length, and the two facts the body cannot state: which column is the date column and
    // what the block's first timestamp was. The column count, the row count and the leading
    // fragment are the body's own header, so nothing is carried twice.
    let rtab = if method == METHOD_CM_COL_TS {
        let len = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let ts_col = crate::varint::read_varint(payload, &mut hpos)? as usize;
        let first = crate::varint::read_varint(payload, &mut hpos)?;
        Some((len, ts_col, first))
    } else {
        None
    };
    // The JSON name-id lane (96) carries one figure and nothing else: the body's length. The
    // table is in the body, and everything the inverse needs beyond it - which name each id
    // is, and where a name goes - is in the table and in the structure of the stream.
    let jkeys = if method == METHOD_CM_JSON_KEYS {
        Some(crate::varint::read_varint(payload, &mut hpos)? as usize)
    } else {
        None
    };
    let mut params = CmParams {
        exp2: 0,
        exp3: 0,
        exp4: 0,
        x86b_kind: X86B_SHIPPED,
        mix_gain: 0,
        adaptive: p.adaptive,
        sse_weights: p.sse_weights,
        match_conf: p.match_conf,
        apm_rate: p.apm_rate,
        exp: p.exp,
        big_match: p.big_match,
        json_val: false,
        mem_bits,
        rate: p.rate,
        mixer_lr: p.mixer_lr,
        lr_warm1: 4,
        lr_warm2: 16,
        lr_cool: 96,
        lr_warm_step: 2,
        model: p.model,
        record,
        sharp_apm: p.sharp_apm,
    };
    params.mem_bits = mem_bits;
    if method == METHOD_CM_EXPERIMENT {
        if exp & !0x7fff != 0 {
            return Err(Error::Corrupt("experimental switches out of range"));
        }
        params.exp = exp as u16;
        if exp2 & !0x7fff != 0 {
            return Err(Error::Corrupt("experimental switches out of range"));
        }
        params.exp2 = exp2 as u16;
        // Bit 15 is this build's "a fourth word follows" marker, not a switch, so the
        // range check runs on the fifteen bits the model reads.
        if exp3 & !(0x7fff | EXP3_HAS_EXP4 as u64) != 0 {
            return Err(Error::Corrupt("experimental switches out of range"));
        }
        params.exp3 = (exp3 & 0x7fff) as u16;
        apply_lr_ctx_sched(&mut params, exp & LR_CTX as u64 != 0);
        if exp4 & !(EXP4_ASSIGNED as u64) != 0 {
            return Err(Error::Corrupt("experimental switches out of range"));
        }
        params.exp4 = exp4 as u16;
        if exp3 & MM_PROBE_V29 as u64 != 0 {
            params.model = Model::V29;
        } else if exp2 & 0x200 != 0 {
            params.model = Model::V23;
        } else if exp2 & 8 != 0 {
            params.model = Model::V26;
        } else if exp & 0x80 != 0 {
            params.model = Model::V6;
        }
        // The knobs with no bit in any switch word, for the same reason and by the same
        // variables as on the encoder side: see `probe_overrides`. A probe payload is
        // only ever read back by the process that wrote it, so an environment variable
        // is the whole of what keeps the two sides in step. `MM_PROBE_BIG` is *not* one
        // of them - it is carried above and read here, so a bucket payload says which
        // match-table size it was coded at.
        if params.exp3 & MM_PROBE_BIG != 0 {
            params.big_match = true;
        }
        probe_overrides(&mut params);
    }
    // The method byte *is* the feature word for the lanes that carry switches there, and
    // one table holds it so the encoder, the decoder and the memory price cannot disagree
    // (`method_switches`). The probe method is not in it: its switches travel in the
    // payload, handled above.
    if let Some((exp, exp2)) = method_switches(method) {
        params.exp = exp;
        params.exp2 = exp2;
        params.exp3 = method_exp3(method);
        params.exp4 = method_exp4(method);
        // Which second-order instruction context the slot behind bit 15 carries. The bit
        // says "there is one"; the byte says which, so a payload carries no second switch.
        params.x86b_kind = method_x86b(method);
        // The per-context rate schedule (method 88) travels with the method byte, not in
        // the payload, so the reader rebuilds it from the same one function the encoder's
        // builder calls.
        apply_lr_ctx_sched(&mut params, true);
    }
    // The two big-match methods carry their table size in the byte, and the declared
    // memory follows from it, so the decoder rebuilds the same tables the encoder used.
    if method_big_match(method) {
        params.big_match = true;
    }
    let p = &params;
    let body = &payload[hpos..];
    let mut m = CmModel::new(p);
    let mut rc = RangeDecoder::new(body)?;
    // The column transform carries its own length: the stream is the transposed block,
    // which is a couple of bytes longer than the block itself.
    let want = if method == METHOD_CM_COLUMN {
        if column_len == 0 || column_len > expected_len + 64 {
            return Err(Error::Corrupt("column length out of range"));
        }
        column_len
    } else if method == METHOD_CM_LINE_TS {
        // The transform is a contraction - every line loses TS_LEN minus DELTA_WIDTH
        // bytes - so a body that is not shorter than the block, or is too short to hold
        // even one field, is refused before the coder runs.
        if delta_len < crate::logts::DELTA_WIDTH || delta_len >= expected_len {
            return Err(Error::Corrupt("timestamp delta length out of range"));
        }
        delta_len
    } else if method == METHOD_CM_LINE_TS_LANE || method == METHOD_CM_LINE_TS_TPL {
        // The delta lane loses one timestamp per line and adds `width` digits per line, so
        // its stream is `block - lines*TS_LEN + width*lines`: shorter than the block for
        // every width the field admits (12 < 24), which is what bounds it here. A line
        // count that cannot fit the block, a width outside the field and a body lane of
        // zero bytes are all refused before the coder runs.
        let (lines, _, width, g) = tsl.ok_or(Error::Corrupt("timestamp lane header missing"))?;
        if width == 0 || width > crate::logts::DELTA_WIDTH || lines == 0 {
            return Err(Error::Corrupt("timestamp lane width out of range"));
        }
        let stamps = lines
            .checked_mul(crate::logts::TS_LEN)
            .ok_or(Error::Corrupt("timestamp lane line count out of range"))?;
        let body = expected_len
            .checked_sub(stamps)
            .ok_or(Error::Corrupt("timestamp lane line count out of range"))?;
        if body == 0 {
            return Err(Error::Corrupt("timestamp lane has no body"));
        }
        if method == METHOD_CM_LINE_TS_TPL {
            // 93's stream is the template stream followed by 90's planes, and the template
            // stream is a contraction of the body lane at worst, so both figures are
            // bounded by the block before either inverse runs. A declared `g` of zero or
            // one that leaves no room for the planes is refused here.
            let planes = width
                .checked_mul(lines)
                .ok_or(Error::Corrupt("template lane length out of range"))?;
            if g == 0 || g > body {
                return Err(Error::Corrupt("template lane stream length out of range"));
            }
            g.checked_add(planes)
                .ok_or(Error::Corrupt("template lane length out of range"))?
        } else {
            body.checked_add(width * lines)
                .ok_or(Error::Corrupt("timestamp lane length out of range"))?
        }
    } else if method == METHOD_CM_LINE_COL_TS {
        // Same argument: 20 bytes of date become 9, so `delta_len < expected_len` holds
        // for every block the encoder accepted. The offset and the head length are the
        // two fields a corrupt header can put outside the block, and both are refused
        // here rather than left to the inverse.
        let (l, len) = rdate.ok_or(Error::Corrupt("record-date layout missing"))?;
        if len < crate::recdate::SECS_LEN || len >= expected_len {
            return Err(Error::Corrupt("record-date delta length out of range"));
        }
        if l.off == 0 || l.off + crate::recdate::TS_LEN > expected_len {
            return Err(Error::Corrupt("record-date offset out of range"));
        }
        len
    } else if method == METHOD_CM_COL_TS {
        // The columnar body is a contraction - every dated row loses eleven bytes - and it
        // carries at least its nine-byte header, so a length outside that window is refused
        // before the coder runs. The date column has to be a column the body can hold; the
        // body's own header is what says how many there are, so the check sits in the
        // inverse, which refuses `ts_col >= ncol` rather than reading past it.
        let (len, _, _) = rtab.ok_or(Error::Corrupt("columnar dated-table header missing"))?;
        if len <= crate::rectab::HEADER || len >= expected_len {
            return Err(Error::Corrupt("columnar body length out of range"));
        }
        len
    } else if method == METHOD_CM_JSON_KEYS {
        // Every name loses at least one byte (`""` is two), so the body is a contraction and
        // the header has to say so before the coder runs: a length that is not smaller than
        // the block is corruption, and so is one too short to hold a table and a document.
        let len = jkeys.ok_or(Error::Corrupt("json name-id body length missing"))?;
        if len < 4 || len >= expected_len {
            return Err(Error::Corrupt("json name-id body length out of range"));
        }
        len
    } else {
        expected_len
    };
    let mut decoded: Vec<u8> = Vec::with_capacity(want.min(1 << 20));
    while decoded.len() < want {
        m.new_byte(&decoded, decoded.len());
        let mut byte = 0u8;
        for _ in 0..8 {
            let p1 = m.predict();
            let bit = if ablate::on(ablate::RC) {
                0
            } else {
                rc.decode_bit_prob(P_MAX - p1)
            };
            m.update(bit);
            byte = (byte << 1) | bit as u8;
        }
        decoded.push(byte);
    }
    if rc.exhausted() {
        return Err(Error::Truncated);
    }
    if method == METHOD_CM_COLUMN {
        let restored = crate::filters::column_decode(&decoded)
            .ok_or(Error::Corrupt("column transform does not invert"))?;
        if restored.len() != expected_len {
            return Err(Error::Corrupt("column transform length mismatch"));
        }
        decoded = restored;
    }
    if method == METHOD_CM_LINE_TS {
        decoded = crate::logts::decode(&decoded, first_ms, expected_len)
            .ok_or(Error::Corrupt("timestamp delta does not invert"))?;
    }
    if method == METHOD_CM_LINE_TS_LANE {
        let (lines, first, width, _) =
            tsl.ok_or(Error::Corrupt("timestamp lane header missing"))?;
        decoded = crate::logts::decode_lanes(&decoded, first, width, lines, expected_len)
            .ok_or(Error::Corrupt("timestamp lane does not invert"))?;
    }
    if method == METHOD_CM_LINE_TS_TPL {
        let (lines, first, width, g) =
            tsl.ok_or(Error::Corrupt("timestamp lane header missing"))?;
        // The body lane is what the block lost: one timestamp per line. Its length is not
        // carried anywhere, exactly as in 90, and it is also what bounds the template
        // stream, so a header that cannot produce it is refused before the inverse runs.
        let body_len = expected_len
            .checked_sub(
                lines
                    .checked_mul(crate::logts::TS_LEN)
                    .ok_or(Error::Corrupt("template lane line count out of range"))?,
            )
            .ok_or(Error::Corrupt("template lane line count out of range"))?;
        if g > decoded.len() || g == 0 || body_len == 0 {
            return Err(Error::Corrupt("template lane stream length out of range"));
        }
        let body = crate::ltpl::decode_body(&decoded[..g], body_len, lines)
            .ok_or(Error::Corrupt("template model does not invert"))?;
        let mut stream = Vec::with_capacity(decoded.len() - g + body_len);
        stream.extend_from_slice(&body);
        stream.extend_from_slice(&decoded[g..]);
        decoded = crate::logts::decode_lanes(&stream, first, width, lines, expected_len)
            .ok_or(Error::Corrupt("template delta lanes do not invert"))?;
    }
    if method == METHOD_CM_LINE_COL_TS {
        let (l, _) = rdate.ok_or(Error::Corrupt("record-date layout missing"))?;
        decoded = crate::recdate::decode(&decoded, l, expected_len)
            .ok_or(Error::Corrupt("record-date delta does not invert"))?;
    }
    if method == METHOD_CM_COL_TS {
        let (_, ts_col, first) =
            rtab.ok_or(Error::Corrupt("columnar dated-table header missing"))?;
        decoded = crate::rectab::decode(&decoded, ts_col, first, expected_len)
            .ok_or(Error::Corrupt("columnar table does not invert"))?;
    }
    if method == METHOD_CM_JSON_KEYS {
        decoded = crate::jsonkeys::decode(&decoded, expected_len)
            .ok_or(Error::Corrupt("json name-id body does not invert"))?;
    }
    if filter != crate::filters::FILTER_NONE {
        crate::filters::decode(filter, &mut decoded);
    }
    out.extend_from_slice(&decoded);
    Ok(())
}

/// Encode a block after priming the model with `dict` (method 7).
pub fn encode_dict_block(data: &[u8], p: &CmParams, dict: &[u8], dict_id: u32) -> Vec<u8> {
    if dict.is_empty() || dict.len() > MAX_DICT {
        return encode_block(data, p);
    }
    let mut combined = Vec::with_capacity(dict.len() + data.len());
    combined.extend_from_slice(dict);
    combined.extend_from_slice(data);
    let base = dict.len();

    // Method 7 is a 1.0 byte with `max()`'s rates: code the body with those, not
    // with whatever the caller passed, or nothing can read the result.
    let p = &encoder_params(METHOD_CM_DICT, p.mem_bits);
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_DICT);
    crate::varint::write_varint(&mut out, dict_id as u64);
    crate::varint::write_varint(&mut out, dict.len() as u64);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(p));
    let body_start = out.len();
    let meter = crate::archive::progress::current_meter();
    {
        let mut m = CmModel::new(p);
        m.prime(&combined[..base]);
        let mut rc = RangeEncoder::new(&mut out);
        for pos in base..combined.len() {
            m.new_byte(&combined, pos);
            let byte = combined[pos];
            for j in (0..8).rev() {
                let bit = ((byte >> j) & 1) as u32;
                let p1 = m.predict();
                rc.encode_bit_prob(P_MAX - p1, bit);
                m.update(bit);
            }
            if pos & 1023 == 1023 {
                if let Some(meter) = &meter {
                    meter.tick(1024);
                }
            }
        }
        rc.finish();
    }
    if out.len() - body_start + 16 >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(crate::lz::METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Model V20 (count-pair counters) primed with the tail of its predecessor:
/// `[56][uvar dict id][uvar dict len][uvar mem][stream]`.
///
/// Same body as [`encode_dict_block`] - the model is run over the dictionary once
/// without coding, then the block is coded from where that left it - but on the model
/// `ultra` selects for text instead of the wide configuration method 7 is pinned to.
pub fn encode_dict_pair_block(data: &[u8], p: &CmParams, dict: &[u8], dict_id: u32) -> Vec<u8> {
    if dict.is_empty() {
        return encode_tuned_v20_pair_block(data, p);
    }
    let mut pp = adaptive_params(Model::V20, p);
    pp.sharp_apm = true;
    let pp = pp.clamped();
    let mut combined = Vec::with_capacity(dict.len() + data.len());
    combined.extend_from_slice(dict);
    combined.extend_from_slice(data);
    let base = dict.len();

    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_CM_DICT_PAIR);
    crate::varint::write_varint(&mut out, dict_id as u64);
    crate::varint::write_varint(&mut out, dict.len() as u64);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(&pp));
    let body_start = out.len();
    let meter = crate::archive::progress::current_meter();
    {
        let mut m = CmModel::new(&pp);
        m.prime(&combined[..base]);
        let mut rc = RangeEncoder::new(&mut out);
        for pos in base..combined.len() {
            m.new_byte(&combined, pos);
            let byte = combined[pos];
            for j in (0..8).rev() {
                let bit = ((byte >> j) & 1) as u32;
                let p1 = m.predict();
                rc.encode_bit_prob(P_MAX - p1, bit);
                m.update(bit);
            }
            if pos & 1023 == 1023 {
                if let Some(meter) = &meter {
                    meter.tick(1024);
                }
            }
        }
        rc.finish();
    }
    if out.len() - body_start + 16 >= data.len() {
        return encode_tuned_v20_pair_block(data, p);
    }
    out
}

/// Decode any CM payload, resolving dictionary ids through `lookup`.
pub fn decode_block_with_dicts<'a>(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    p: &CmParams,
    lookup: &dyn Fn(u32) -> Option<&'a [u8]>,
) -> Result<()> {
    let method = match payload.first() {
        Some(&METHOD_CM_DICT) => METHOD_CM_DICT,
        Some(&METHOD_CM_DICT_PAIR) => METHOD_CM_DICT_PAIR,
        _ => return decode_block(payload, out, expected_len, p),
    };
    let mut hpos = 1usize;
    let raw_id = crate::varint::read_varint(payload, &mut hpos)?;
    let dict_len = crate::varint::read_varint(payload, &mut hpos)?;
    let mem = crate::varint::read_varint(payload, &mut hpos)?;
    // Method 56 names V20-pair, and the payload's declared memory recovers the table
    // size the encoder used. Method 7 is a 1.0 byte: its rates are `max()`'s and its
    // model is V1, both frozen in `params_for_method`, because a caller must not be
    // able to change how an archive that already exists decodes. This used to use the
    // caller's set directly ("the container passes `wide()`"), which meant a 1.0
    // archive's primed blocks - written at rate 4 / mixer_lr 14 - were read at rate 5
    // / mixer_lr 10 and came back as the right number of wrong bytes.
    let owned;
    let p: &CmParams = if method == METHOD_CM_DICT_PAIR {
        // The payload declares the table it was coded with, and nothing about it may
        // come from the caller: `encode_dict_pair_block` builds its model with
        // `adaptive_params(Model::V20, _)`, which starts from `max()` and therefore has
        // `big_match = false` whatever the caller passed, and it declares exactly the
        // counter table it used. Clamping the derived size to the caller's figure undid
        // that - a payload written at 2^18 and read by a caller holding `wide()`
        // (2^24) rebuilt a 2^24 table and returned `Truncated` instead of the block.
        let mut t = adaptive_params(Model::V20, p);
        t.sharp_apm = true;
        t.big_match = false;
        t.mem_bits = mem_bits_from_declared(mem, t.model, t.big_match, 0);
        owned = t;
        &owned
    } else {
        let mut t = params_for_method(METHOD_CM_DICT).unwrap_or_else(CmParams::max);
        t.model = model_for_method(METHOD_CM_DICT).unwrap_or(Model::V1);
        t.mem_bits = mem_bits_from_declared(mem, t.model, false, 0);
        owned = t;
        &owned
    };
    if raw_id > u32::MAX as u64 {
        return Err(Error::Corrupt("dictionary id out of range"));
    }
    let dict =
        lookup(raw_id as u32).ok_or(Error::Unsupported("dictionary not installed for this id"))?;
    if (dict.len() as u64) < dict_len {
        return Err(Error::Corrupt(
            "dictionary shorter than the block header says",
        ));
    }
    // The writer primes from the *suffix* of its predecessor - the part that fits
    // `MAX_DICT` - while the reader holds the whole predecessor block, so the declared
    // length selects the tail. An older payload declares exactly the length it was given,
    // where this reduces to the identity.
    let dict = &dict[dict.len() - dict_len as usize..];
    let body = &payload[hpos..];
    let mut m = CmModel::new(p);
    let mut rc = RangeDecoder::new(body)?;
    let mut decoded: Vec<u8> = Vec::with_capacity(dict.len() + expected_len.min(1 << 20));
    decoded.extend_from_slice(dict);
    let base = decoded.len();
    m.prime(&decoded[..base]);
    while decoded.len() < base + expected_len {
        m.new_byte(&decoded, decoded.len());
        let mut byte = 0u8;
        for _ in 0..8 {
            let p1 = m.predict();
            let bit = rc.decode_bit_prob(P_MAX - p1);
            m.update(bit);
            byte = (byte << 1) | bit as u8;
        }
        decoded.push(byte);
    }
    if rc.exhausted() {
        return Err(Error::Truncated);
    }
    out.extend_from_slice(&decoded[base..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The delta lane is method 79's model over a narrower field, and it has to prove the
    /// four things that make it shippable: it round-trips through the container's decoder,
    /// it is smaller than 79 on the bytes 79 exists for, the *declared* header is the
    /// transform's own (so the inverse can be reached at all), and it declines on a block
    /// 79 declines rather than writing a payload it cannot read.
    #[test]
    fn the_delta_lane_is_method_79s_model_over_a_narrower_field() {
        // One stamped line every ~80 bytes, deltas under a thousand and *unpredictable*
        // like the corpus's are: a delta series with a cycle in it is a series the inline
        // field can learn from its own digits, which is not the shape this lane is for.
        let mut data = Vec::new();
        let mut ms = 1_730_000_000_206u64;
        let mut x = 0x2545_F491u32;
        for i in 0..4_000u32 {
            data.extend_from_slice(&crate::logts::text(ms));
            data.extend_from_slice(
                format!(
                    " INFO [api-gateway] request completed status={} duration_ms={} n={i}\n",
                    200 + i % 5,
                    1_000 + (i * 37) % 997
                )
                .as_bytes(),
            );
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ms += (x % 900) as u64;
        }
        let p = CmParams {
            mem_bits: 20,
            ..CmParams::max()
        };
        let field = encode_line_ts_block(&data, &p);
        let lane = encode_line_ts_lane_block(&data, &p);
        assert_eq!(field[0], METHOD_CM_LINE_TS);
        assert_eq!(lane[0], METHOD_CM_LINE_TS_LANE);

        // The pane is a lane and not a field: 79 spends twelve bytes a line on it, the lane
        // spends the widest delta's digits, so the *stream* is shorter by nine bytes a line
        // before a single byte is coded.
        let l = crate::logts::encode_lanes(&data).expect("a stamped log");
        assert_eq!(l.width, crate::logts::width_for(l.widest));
        assert!(l.width < 6, "width {} on a sub-second series", l.width);

        for (name, payload) in [("79", &field), ("90", &lane)] {
            let mut back = Vec::new();
            decode_block(payload, &mut back, data.len(), &CmParams::max())
                .unwrap_or_else(|e| panic!("method {name}: {e:?}"));
            assert_eq!(back, data, "method {name} must round-trip exactly");
        }
        assert!(
            lane.len() < field.len(),
            "the narrower field must be smaller: 90 {} B against 79 {} B",
            lane.len(),
            field.len()
        );

        // A block that is not a stamped log is declined by both, and a declined payload is
        // a stored one - so the candidate can only ever cost a pass, never a byte.
        let mut prose = data.clone();
        prose.splice(
            0..crate::logts::TS_LEN,
            b"the date is 2024-10-27 and that is".iter().copied(),
        );
        assert_eq!(
            encode_line_ts_lane_block(&prose, &p)[0],
            crate::lz::METHOD_STORED
        );
        assert_eq!(
            encode_line_ts_block(&prose, &p)[0],
            crate::lz::METHOD_STORED
        );

        // The header a corrupt archive could carry: a width outside the field, a line count
        // that cannot fit the block, and a line count of zero are refused *before* the
        // coder runs, not left to the inverse.
        let mut hdr = 1usize;
        crate::varint::read_varint(&lane, &mut hdr).expect("mem");
        // `[90][mem][lines][first_ms][width][stream]`
        for (lines, width) in [(0u64, 3u64), (60_000, 3), (600, 0), (600, 13)] {
            let mut bad = vec![METHOD_CM_LINE_TS_LANE];
            let mut at = 1usize;
            let mem = crate::varint::read_varint(&lane, &mut at).expect("mem");
            crate::varint::write_varint(&mut bad, mem);
            crate::varint::write_varint(&mut bad, lines);
            crate::varint::write_varint(&mut bad, 1_730_000_000_206);
            crate::varint::write_varint(&mut bad, width);
            bad.extend_from_slice(&lane[at..]);
            let mut out = Vec::new();
            assert!(
                decode_block(&bad, &mut out, data.len(), &CmParams::max()).is_err(),
                "a header of lines={lines} width={width} must be refused"
            );
        }
    }

    /// The probe switch channel is 13 bits wide and both sides must agree on it:
    /// `encode_experiment` masks what `decode_block` accepts, so a caller that
    /// passes junk switches still writes a payload that reads back, and anything
    /// above bit 12 is dropped rather than encoded into an undecodable stream.
    /// Every switch that changes the model has to travel in the method byte. An earlier sweep
    /// found the one that did not: `big_match` reached the layered lanes while their
    /// method byte (65/68) said nothing about it, so every block of 8 MiB or more on
    /// `max` decoded with 2^20 match tables against the 2^24 the encoder built -
    /// silesia's 43 MB archive could be written and never extracted. The BM variants
    /// (74/75) carry the switch, and this test is what would have caught its absence.
    #[test]
    fn layered_lanes_round_trip_with_big_match() {
        let nl = '\n';
        let mut text = String::new();
        for i in 0..6000u32 {
            text.push_str(&format!(
                "{},{},{},{}",
                i,
                ["alpha", "beta", "gamma"][(i % 3) as usize],
                i % 89,
                (i * 7919) % 100
            ));
            text.push(nl);
        }
        let data = text.into_bytes();
        let mem = CmParams::max();
        for big in [false, true] {
            for (name, payload) in [
                ("second layer", encode_second_layer_block(&data, &mem, big)),
                ("line layer", encode_line_layer_block(&data, &mem, big)),
            ] {
                assert_eq!(
                    payload[0] == 74 || payload[0] == 75,
                    big,
                    "{name}: the method byte must say whether the match tables are 2^24"
                );
                let mut out = Vec::new();
                decode_block(&payload, &mut out, data.len(), &CmParams::max())
                    .unwrap_or_else(|e| panic!("{name} big={big}: {e:?}"));
                assert_eq!(out, data, "{name} big={big} did not round-trip");
            }
        }
    }

    #[test]
    fn the_probe_channel_is_masked_to_the_bits_the_decoder_accepts() {
        let data: Vec<u8> = (0..2048u32)
            .map(|i| (i.wrapping_mul(37) >> 3) as u8)
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 16,
            ..CmParams::max()
        });
        // The words are 15 bits each since an earlier sweep (the indirect, mixer, match and
        // word-model experiments needed the bits above 3, 11 and 13 in the second word);
        // the contract under test is unchanged - what the decoder refuses is never
        // written, whatever the caller passes.
        let masked = encode_experiment(&data, &p, 0x7fff, 0x7fff);
        let junk = encode_experiment(&data, &p, 0xffff, 0xffff);
        assert_eq!(masked, junk, "switches above bit 14 must be dropped");
        // `decode_block` appends to the vector, it does not fill a sized buffer.
        let mut out = Vec::new();
        decode_block(&junk, &mut out, data.len(), &p).expect("probe payload decodes");
        assert_eq!(out, data);
    }

    /// The probe channel must reach `ultra`'s table size (2^27), carry a third switch
    /// word, and keep the old two-word entry point bit-identical to `exp3 = 0`.
    ///
    /// Before this, `encode_experiment` clamped to 2^26 and the decoder refused a
    /// declared table above it, so no `ultra` payload could be measured or varied
    /// through the probe - which is why `METHOD_CM_TUNED_V24_STATE_PAIR` had to be
    /// promoted to a real method byte instead.
    #[test]
    fn the_probe_reaches_ultras_table_and_carries_a_third_word() {
        let data: Vec<u8> = (0..2048u32)
            .map(|i| (i.wrapping_mul(37) >> 3) as u8)
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 27,
            ..CmParams::max()
        });
        let enc27 = encode_experiment(&data, &p, 0, 0);
        assert_eq!(enc27[0], METHOD_CM_EXPERIMENT);
        // The declared table is the bit count (27), not a byte figure, and it is what
        // the decoder rebuilds from.
        assert_eq!(
            declared_memory(&enc27),
            u64::MAX,
            "a probe payload reports no budget"
        );
        let mut out = Vec::new();
        decode_block(&enc27, &mut out, data.len(), &p).expect("a 2^27 probe payload decodes");
        assert_eq!(out, data);

        // The third word travels: a different value is a different payload that still
        // decodes to the same bytes.
        let enc3 = encode_experiment3(&data, &p, 0, 0, 0x1234);
        assert_ne!(enc3, enc27, "exp3 must be in the payload");
        let mut out3 = Vec::new();
        decode_block(&enc3, &mut out3, data.len(), &p).expect("a payload with exp3 decodes");
        assert_eq!(out3, data);

        // The two-word form *is* the three-word form with a zero third word. The third
        // word is read on its fifteen switch bits - bit 15 is the fourth-word marker, which
        // the encoder sets from the fourth word and never from the caller - so 0x9abc and
        // 0x1abc are the same switch word, and neither carries a marker because no fourth
        // word follows.
        assert_eq!(
            encode_experiment(&data, &p, 0, 0),
            encode_experiment3(&data, &p, 0, 0, 0)
        );
        assert_eq!(
            encode_experiment3(&data, &p, 0, 0, 0x1abc),
            encode_experiment3(&data, &p, 0, 0, 0x1abc & 0x7fff),
            "the third word is read on its fifteen switch bits"
        );
        assert_ne!(
            encode_experiment4(&data, &p, 0, 0, 0x1abc, LONG_ORDER8),
            encode_experiment3(&data, &p, 0, 0, 0x1abc),
            "a fourth word makes a different payload"
        );
    }

    /// The probe's own guards, both new: a declared table above 2^27 and a third word
    /// above its mask are refused, not clamped, so a hand-built payload cannot make
    /// the decoder allocate 512 MiB of counters per block.
    #[test]
    fn a_probe_payload_above_the_new_ceiling_is_refused() {
        let data = vec![0u8; 64];
        let p = CmParams::max();
        // [41][exp][exp2][exp3][mem_bits][body]: mem_bits 28 is above the ceiling.
        let payload = [
            METHOD_CM_EXPERIMENT,
            0,
            0,
            0,
            28,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut out = Vec::new();
        let err = decode_block(&payload, &mut out, data.len(), &p).unwrap_err();
        assert!(format!("{err}").contains("experimental table size out of range"));
        // `exp3` bit 15 is the "a fourth word follows" marker, so the word itself is full:
        // a value above bit 15 is what has to be refused now (LEB128 0x80 0x80 0x04 for
        // 0x1_0000). This used to feed 0x8000, which is a legitimate marker.
        let payload = [
            METHOD_CM_EXPERIMENT,
            0,
            0,
            0x80,
            0x80,
            0x04,
            16,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut out = Vec::new();
        let err = decode_block(&payload, &mut out, data.len(), &p).unwrap_err();
        assert!(format!("{err}").contains("experimental switches out of range"));
        // A fourth word *above* its own mask is refused the same way, and the case has
        // moved four times as bits were claimed - bit 6 until the agreement stage took it,
        // bit 10 until the counter pair moved up to it, bit 11 until the x86 role context
        // took that one, and now the whole sixteen-bit word, since method 101 claimed bit
        // 15. So the refusal is *above* the word: `exp4 = 0x1_0000` (LEB128 0x80 0x80
        // 0x04) is not one this build wrote, and a builder that read it as 0 would decode
        // a stream it never coded.
        let payload = [
            METHOD_CM_EXPERIMENT,
            0,
            0,
            0x80,
            0x80,
            0x02,
            0x80,
            0x80,
            0x04,
            16,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut out = Vec::new();
        let err = decode_block(&payload, &mut out, data.len(), &p).unwrap_err();
        assert!(format!("{err}").contains("experimental switches out of range"));
        // And the bit 101 claims is *accepted*, which is the other half of the claim: the
        // word the previous assertion refuses is one bit wider than the one this build
        // reads.
        assert_eq!(X86_SECOND, 0x8000);
        assert_ne!(X86_SECOND & EXP4_ASSIGNED, 0, "bit 15 is a slot now");
    }

    /// The promoted probe configuration must round-trip at `ultra`'s table size -
    /// 2^27, which the probe method refuses. This is the test that would have caught
    /// shipping the same feature word as `METHOD_CM_EXPERIMENT`.
    #[test]
    fn the_promoted_probe_method_round_trips_at_ultra_table_size() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| {
                let w = i.wrapping_mul(2654435761);
                b"abcdefghijklmnopqrstuvwxyz "[(w >> 13) as usize % 27]
            })
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 27,
            ..CmParams::max()
        });
        let enc = encode_tuned_v24_state_pair_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_TUNED_V24_STATE_PAIR);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("v24 decodes");
        assert_eq!(out, data, "v24 must round-trip exactly");
        // And it is not the same payload as the pair model it competes with.
        let pair = encode_tuned_v20_pair_block(&data, &p);
        assert_ne!(enc, pair, "v24 must be its own model, not a rename");
    }

    /// The line lane on merged pair counters (method 78) must round-trip, must be its
    /// own payload rather than a rename of the plain-counter line lane, and must be
    /// exactly the configuration the probe channel measured - the switch pair the
    /// method byte carries is `exp` 32 / `exp2` 0x10, with the model's own pair slots
    /// and its folded adaptation rate standing in for the probe's `exp` 16|64.
    #[test]
    fn the_line_pair_method_round_trips_and_is_the_probe_configuration_it_came_from() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| {
                let w = i.wrapping_mul(2654435761);
                b"abcdefghijklmnopqrstuvwxyz 
"[(w >> 13) as usize % 28]
            })
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 27,
            ..CmParams::max()
        });
        let enc = encode_line_pair_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_PAIR);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 78 decodes");
        assert_eq!(out, data, "method 78 must round-trip exactly");
        // Not a rename: the plain-counter line lane is a different payload on the same
        // bytes, and so is the pair lane's own non-line model.
        let plain = encode_line_ind_block(&data, &p);
        assert_ne!(enc, plain, "the pair slot must change the payload");
        // The declared memory has to price the four-byte slot and still recover the
        // table size, or the payload is not self-describing. The figure is computed from
        // the *lane's* parameter set - `CmParams::max` is model V2's two-byte slot, and
        // pricing that instead is the 2x under-declaration the V24 lanes carry.
        let mut lane = adaptive_params(Model::V29, &p);
        lane.exp = SELECTOR_EXP;
        lane.exp2 = 0x10;
        assert_eq!(lane.model.slot_bytes(), 4, "V29 reads the merged pair slot");
        assert_eq!(
            mem_bits_from_declared(decoder_mem_bytes(&lane), Model::V29, false, 0),
            27,
            "method 78 declares the pair slot, and the figure must recover 2^27"
        );
        // The probe channel reaches the same model from `exp` 16|64 on V11's line lane,
        // with its rate word at -2 (bits 5 and 6, one index unit faster each): that pair
        // is what `Model::V29::sm_rate_off` folds into the lane.
        let mut probe = adaptive_params(Model::V23, &p);
        probe.sharp_apm = true;
        probe.exp = SELECTOR_EXP | 16 | 64;
        // exp2 bit 9 is the probe's *model selector* (the line lane); bit 4 is the
        // indirect model. A method byte does not carry the selector, because the byte
        // itself names the model.
        probe.exp2 = 0x210;
        let via_probe = encode_experiment3(&data, &probe, probe.exp, probe.exp2, 96);
        let mut out2 = Vec::new();
        decode_block(&via_probe, &mut out2, data.len(), &p).expect("probe decodes");
        assert_eq!(out2, data);
        // Same model, same switches, same stream. The two headers are the same six
        // bytes by coincidence: the probe writes three switch words plus a one-byte table
        // *bit count*, a method byte writes one five-byte *byte figure*.
        assert_eq!(
            enc.len(),
            via_probe.len(),
            "method 78 must be the probe configuration, header and all"
        );
        assert_eq!(
            &enc[6..],
            &via_probe[6..],
            "the coded streams must be identical if the lane is the switch pair it claims"
        );
        // And the rate word is not cosmetic: at 0 the same lane writes a different
        // payload, which is what the sweep measured.
        let unrated = encode_experiment3(&data, &probe, probe.exp, probe.exp2, 0);
        assert_ne!(
            unrated.len(),
            via_probe.len(),
            "the rate word must move bytes"
        );
    }

    /// Skip the method byte and `n` header varints, so two payloads with different header
    /// widths can be compared on their coded stream.
    fn coded_body(payload: &[u8], n: usize) -> &[u8] {
        let mut at = 1usize;
        for _ in 0..n {
            crate::varint::read_varint(payload, &mut at).expect("header varint");
        }
        &payload[at..]
    }

    /// A block with long repeats, built the way a corpus has them: one passage, then the
    /// same passage again with a handful of edits.
    fn repeated_block() -> Vec<u8> {
        const WORDS: [&str; 10] = [
            "the", "match", "model", "pointer", "repeat", "block", "context", "byte", "of", "and",
        ];
        let mut passage = Vec::new();
        let mut x = 0x2545_F491u32;
        while passage.len() < 6_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            passage.extend_from_slice(WORDS[(x % 10) as usize].as_bytes());
            passage.push(if x & 0x100 != 0 { b' ' } else { 10 });
        }
        let mut data = Vec::new();
        for copy in 0..3u32 {
            let mut part = passage.clone();
            // Three edits per copy: a pure triple would be a run, which even a 1-byte
            // context predicts, and the match model would not be what is measured.
            for k in 0..3usize {
                let at = (997 + k * 1531 + copy as usize * 613) % part.len();
                part[at] = b'#' + (copy as u8 % 7) + k as u8;
            }
            data.extend_from_slice(&part);
        }
        data
    }

    /// The continuing match model, on the two lanes it ships on.
    ///
    /// Three things are asserted, and they are the three that make this shippable: the
    /// switch *on* is a smaller payload on repeat-heavy bytes, the switch *off* is the
    /// shipped lane byte for byte (so no existing payload changes meaning), and the
    /// method byte is the switch pair it claims to be (a lane that does not reproduce the
    /// probe configuration is a lane nobody can sweep again).
    #[test]
    fn the_continuing_match_model_is_a_win_and_the_switch_off_is_the_shipped_lane() {
        let data = repeated_block();
        let p = CmParams {
            mem_bits: 20,
            ..CmParams::max()
        };
        let mut probe = adaptive_params(Model::V23, &p);
        probe.sharp_apm = true;
        probe.exp = SELECTOR_EXP;
        probe.exp2 = 0x10;

        // 78's lane, and the same lane with the continuing model (method 80).
        let off = encode_line_pair_block(&data, &p);
        let on = encode_line_pair_mm_block(&data, &p);
        assert_eq!(on[0], METHOD_CM_LINE_PAIR_MM);
        let mut back = Vec::new();
        decode_block(&on, &mut back, data.len(), &p).expect("method 80 decodes");
        assert_eq!(back, data, "method 80 must round-trip exactly");
        assert!(
            on.len() < off.len(),
            "the continuing pointer must be smaller on repeats: 80 {} B against 78 {} B",
            on.len(),
            off.len()
        );

        // The switch is exactly the difference: `exp3` with the V29 selector and no
        // match-model bit reproduces method 78's stream, and with both bits set it
        // reproduces method 80's. The probe headers are a different width from the
        // method byte's, so the comparison is on the coded body.
        let as_78 = encode_experiment3(&data, &probe, SELECTOR_EXP, 0x10, MM_PROBE_V29);
        assert_eq!(
            coded_body(&off, 1),
            coded_body(&as_78, 4),
            "with the match-model switch clear, method 78 must be the probe configuration"
        );
        let as_79 = encode_experiment3(
            &data,
            &probe,
            SELECTOR_EXP,
            0x10,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
        );
        assert_eq!(
            coded_body(&on, 1),
            coded_body(&as_79, 4),
            "method 80 must be the probe configuration with both continue bits"
        );
        // And the switch is not cosmetic on this fixture: it moves the payload.
        assert_ne!(off.len(), on.len(), "the switch must move bytes");
    }

    /// Method 81 is method 74's lane with the same one switch, and it still declares the
    /// 2^24 match tables the byte promises.
    #[test]
    fn the_second_layer_twin_is_method_74_with_the_continuing_model() {
        let data = repeated_block();
        let p = CmParams {
            mem_bits: 18,
            ..CmParams::max()
        };
        let off = encode_second_layer_block(&data, &p, true);
        let on = encode_second_layer_mm_block(&data, &p);
        assert_eq!(off[0], METHOD_CM_SECOND_LAYER_BM);
        assert_eq!(on[0], METHOD_CM_SECOND_LAYER_BM_MM);
        let mut back = Vec::new();
        decode_block(&on, &mut back, data.len(), &p).expect("method 81 decodes");
        assert_eq!(back, data, "method 81 must round-trip exactly");
        // The header is the same shape as 74's, and the declared figure still recovers
        // the counter table size - the match tables are the 2^24 pair for both.
        let mut at = 1usize;
        let declared = crate::varint::read_varint(&on, &mut at).expect("declared bytes");
        assert_eq!(
            mem_bits_from_declared(declared, Model::V11, true, 0),
            18,
            "method 81's declared memory must recover the table size it was built at"
        );
        assert!(
            on.len() < off.len(),
            "the continuing pointer must be smaller on repeats: 81 {} B against 74 {} B",
            on.len(),
            off.len()
        );
    }

    /// Methods 83 and 84 are method 80's lane with the bucket, at the two table sizes
    /// 80 and 81 already declare.
    ///
    /// Four things are asserted, and they are the four that make this shippable: each id
    /// names the table size the pool plan charges (so a block cannot be handed the 2^24
    /// pair where the plan priced 2^20), each round-trips exactly, the bucket *off* is the
    /// shipped lane byte for byte (so no existing payload changes meaning), and the switch
    /// moves bytes on repeat-heavy input (so the bit is live rather than decorative).
    #[test]
    fn the_bucket_lanes_round_trip_at_the_table_size_their_byte_names() {
        let data = repeated_block();
        let p = CmParams {
            mem_bits: 18,
            ..CmParams::max()
        };
        // What 80's lane codes, for the comparison below.
        let m80 = encode_line_pair_mm_block(&data, &p);
        assert_eq!(m80[0], METHOD_CM_LINE_PAIR_MM);

        for (method, big) in [
            (METHOD_CM_LINE_PAIR_BUCKET, false),
            (METHOD_CM_LINE_PAIR_BM_BUCKET, true),
        ] {
            let enc = if big {
                encode_line_pair_mm_bucket_block(&data, &p)
            } else {
                encode_line_pair_mm_bucket_small_block(&data, &p)
            };
            assert_eq!(enc[0], method);
            let mut back = Vec::new();
            decode_block(&enc, &mut back, data.len(), &p)
                .unwrap_or_else(|e| panic!("method {method} decodes: {e:?}"));
            assert_eq!(back, data, "method {method} must round-trip exactly");
            // The declared figure recovers the table size, at the width the byte names.
            let mut at = 1usize;
            let declared = crate::varint::read_varint(&enc, &mut at).expect("declared bytes");
            assert_eq!(
                mem_bits_from_declared(declared, Model::V29, big, 0),
                18,
                "method {method}: the declared memory must recover the table size"
            );
            assert_eq!(
                method_big_match(method),
                big,
                "method {method}: the table size is a property of the byte"
            );
            // 80's table size is what 84 keeps and 83 does not.
            let declared_80 = {
                let mut at = 1usize;
                crate::varint::read_varint(&m80, &mut at).expect("declared bytes")
            };
            if !big {
                assert_eq!(
                    declared, declared_80,
                    "method 84 must declare exactly the memory method 80 does"
                );
            }
        }

        // The byte has to reconstruct the *whole* parameter set the encoder used, field by
        // field - not merely a set that happens to code the same bytes on one fixture.
        // A lane whose `sharp_apm` or `mixer_lr` the byte does not name still round-trips
        // through `decode_block` in this module (both sides read `params_for_method`) while
        // dying at the container's first block with "compressed stream truncated"; that is
        // exactly how a stale build of this branch shipped a 458,780 B `tree` archive
        // nothing could read, so the comparison is written out rather than assumed.
        for (method, big) in [
            (METHOD_CM_LINE_PAIR_BUCKET, false),
            (METHOD_CM_LINE_PAIR_BM_BUCKET, true),
        ] {
            let mut built = adaptive_params(Model::V29, &p);
            built.sharp_apm = true;
            built.exp = SELECTOR_EXP;
            built.exp2 = 0x10;
            built.exp3 = MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET;
            built.big_match = big;
            let lane = payload_params(method, decoder_mem_bytes(&built.clamped()))
                .unwrap_or_else(|| panic!("method {method} names a parameter record"));
            assert_eq!(lane.model, built.model, "method {method}");
            assert_eq!(lane.mem_bits, built.mem_bits, "method {method}");
            assert_eq!(lane.exp, built.exp, "method {method}");
            assert_eq!(lane.exp2, built.exp2, "method {method}");
            assert_eq!(lane.exp3, built.exp3, "method {method}");
            assert_eq!(lane.big_match, built.big_match, "method {method}");
            assert_eq!(lane.sharp_apm, built.sharp_apm, "method {method}");
            assert_eq!(lane.adaptive, built.adaptive, "method {method}");
            assert_eq!(lane.mixer_lr, built.mixer_lr, "method {method}");
            assert_eq!(lane.rate, built.rate, "method {method}");
            assert_eq!(lane.match_conf, built.match_conf, "method {method}");
            assert_eq!(lane.sse_weights, built.sse_weights, "method {method}");
        }

        // The bucket *off* is method 80, byte for byte, through the probe channel: this is
        // the proof that the switch is inert unless a byte names it.
        let mut probe = adaptive_params(Model::V29, &p);
        probe.sharp_apm = true;
        let no_bucket = encode_experiment3(
            &data,
            &probe,
            SELECTOR_EXP,
            0x10,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
        );
        assert_eq!(
            coded_body(&m80, 1),
            coded_body(&no_bucket, 4),
            "with the bucket switch clear, method 80 must be the probe configuration"
        );
        // And it is not cosmetic: the bucket moves the payload on this fixture.
        let m84 = encode_line_pair_mm_bucket_small_block(&data, &p);
        assert_ne!(
            m80.len(),
            m84.len(),
            "the bucket must move bytes on repeat-heavy input"
        );
        // A depth is one bit or the other, never both - and never something a payload can
        // ask for that the encoder would not build.
        assert_eq!(match_bucket_depth(0), 0);
        assert_eq!(match_bucket_depth(MM_BUCKET), MATCH_BUCKET);
        assert_eq!(match_bucket_depth(MM_BUCKET2), 2);
        assert_eq!(
            match_bucket_depth(MM_BUCKET | MM_BUCKET2),
            0,
            "two depths at once is no bucket, on both sides"
        );
    }

    /// Every lane the combination search sweeps has to be reachable *and exactly
    /// reproducible* through the probe channel, because the probe is where the numbers
    /// come from: a probe configuration that is one bit off the lane it is standing in
    /// for prices a model nobody ships.
    ///
    /// This is the gate the search runs behind. It compares the **coded body** (the
    /// headers differ in width by construction: a method byte plus one varint against a
    /// method byte plus four), so equality here means the two payloads code the same
    /// bits with the same model - not merely that both decode.
    ///
    /// Covered: 78 and 80 (the line-pair parents), 82 and 83 (the column lane, with and
    /// without the continuing match model), 85/86 (the bucket at each table size — the
    /// pair the ladder has to choose between by block size) and 82's four switches on top
    /// of the bucket, which is the one combination no shipped byte can name.
    #[test]
    fn the_probe_channel_reproduces_every_lane_in_the_combination_space() {
        let data = repeated_block();
        let p = CmParams {
            mem_bits: 18,
            ..CmParams::max()
        };
        let probe = |exp: u16, exp2: u16, exp3: u16| {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            encode_experiment3(&data, &q, exp, exp2, exp3)
        };
        // `(name, lane payload, probe switches)`. `MM_PROBE_V29` is in every row: the
        // probe selects the pair-counter line model with it, which is what all six
        // shipped lanes in this space use.
        let v29 = MM_PROBE_V29;
        let cont = MM_CONTINUE | MM_CONTINUE2;
        let rows: [(&str, Vec<u8>, [u16; 3]); 9] = [
            (
                "78",
                encode_line_pair_block(&data, &p),
                [SELECTOR_EXP, 0x10, v29],
            ),
            (
                "80",
                encode_line_pair_mm_block(&data, &p),
                [SELECTOR_EXP, 0x10, v29 | cont],
            ),
            (
                "82",
                encode_line_col_block(&data, &p),
                [SELECTOR_EXP, LINE_COL_EXP2, v29],
            ),
            (
                "83",
                encode_line_col_mm_block(&data, &p),
                [SELECTOR_EXP, LINE_COL_EXP2, v29 | cont],
            ),
            (
                "86",
                encode_line_pair_mm_bucket_small_block(&data, &p),
                [SELECTOR_EXP, 0x10, v29 | cont | MM_BUCKET],
            ),
            (
                "85",
                encode_line_pair_mm_bucket_block(&data, &p),
                [SELECTOR_EXP, 0x10, v29 | cont | MM_BUCKET | MM_PROBE_BIG],
            ),
            // The three ids that carry the line-column family's whole `exp2` stack, so the
            // lane a `combined_grid.py` row stands in for is proved and not assumed. 82 is
            // covered above; 84 and 89 are the two the ladder actually lands on, and 88 is
            // the lane whose one difference from 84 is a `exp` bit the probe now reads as
            // the schedule as well.
            (
                "84",
                encode_line_col_mm_wide_block(&data, &p),
                [SELECTOR_EXP, LINE_COL_MM_WIDE_EXP2, v29 | cont],
            ),
            (
                "88",
                encode_line_col_mm_wide_lr_block(&data, &p),
                [LINE_COL_MM_WIDE_LR_EXP, LINE_COL_MM_WIDE_EXP2, v29 | cont],
            ),
            (
                "89",
                encode_line_col_layer_block(&data, &p),
                [SELECTOR_EXP, LINE_COL_LAYER_EXP2, v29 | cont | MM_BUCKET],
            ),
        ];
        for (name, lane, [exp, exp2, exp3]) in rows {
            let enc = probe(exp, exp2, exp3);
            assert_eq!(
                coded_body(&lane, 1),
                coded_body(&enc, 4),
                "method {name} must be the probe configuration {exp}/{exp2:#x}/{exp3:#x}"
            );
            // And the probe payload says what it is, so the figure can be attributed to
            // the configuration that produced it - including the match-table size.
            let mut at = 1usize;
            assert_eq!(
                crate::varint::read_varint(&enc, &mut at).expect("exp"),
                exp as u64
            );
            assert_eq!(
                crate::varint::read_varint(&enc, &mut at).expect("exp2"),
                exp2 as u64
            );
            assert_eq!(
                crate::varint::read_varint(&enc, &mut at).expect("exp3"),
                exp3 as u64
            );
            let mut back = Vec::new();
            decode_block(&enc, &mut back, data.len(), &p)
                .unwrap_or_else(|e| panic!("the probe row for {name} decodes: {e:?}"));
            assert_eq!(back, data, "the probe row for {name} round-trips");
        }

        // The bucket lane plus 82's four switches: the combination this round measures,
        // and the one no shipped method byte names. It must be reachable through the
        // probe - which is the whole point of `MM_PROBE_BIG` - and round-trip.
        let stacked = probe(
            SELECTOR_EXP,
            LINE_COL_EXP2,
            v29 | cont | MM_BUCKET | MM_PROBE_BIG,
        );
        let mut back = Vec::new();
        decode_block(&stacked, &mut back, data.len(), &p).expect("the stacked lane decodes");
        assert_eq!(back, data, "the stacked lane round-trips");

        // The four switch bits are all still live on the bucket lane: clearing any one of
        // them moves the payload, so a combination cannot be a rename of another.
        let full = stacked.len();
        for (bit, what) in [
            (0x0080u16, "column contexts"),
            (0x1000, "second first-layer mixer"),
            (0x2000, "learned match confidence"),
            (0x4000, "indirect word model"),
        ] {
            let without = probe(
                SELECTOR_EXP,
                LINE_COL_EXP2 & !bit,
                v29 | cont | MM_BUCKET | MM_PROBE_BIG,
            );
            assert_ne!(
                without.len(),
                full,
                "with the {what} clear the payload must differ"
            );
        }
    }

    /// Method 89 has to be the probe configuration it claims to be, field for field, and
    /// each of the three bits it adds to 83 has to move bytes: a switch that is set in the
    /// parameter record but never read is the failure `the_line_column_method_*` exists to
    /// close, and shipping a second one would be the same bug with a new id.
    #[test]
    fn method_89_is_83_plus_the_bucket_layer_sparse_and_ind16() {
        let data = repeated_block();
        let p = CmParams {
            mem_bits: 18,
            ..CmParams::max()
        };
        let enc = encode_line_col_layer_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_LAYER_BUCKET);
        let mut back = Vec::new();
        decode_block(&enc, &mut back, data.len(), &p).expect("method 89 decodes");
        assert_eq!(back, data, "method 89 must round-trip exactly");

        // The declared figure recovers the counter-table size at 86's geometry (the 2^20
        // match pair), so the byte names its own tables.
        let mut at = 1usize;
        let declared = crate::varint::read_varint(&enc, &mut at).expect("declared bytes");
        // Method 89 sets no `exp4` bit, so the constant term is zero: the fourth argument
        // is the same `extra_table_bytes(method_exp4(..), method_x86b(..))` every caller
        // passes.
        assert_eq!(mem_bits_from_declared(declared, Model::V29, false, 0), 18);
        assert!(!method_big_match(METHOD_CM_LINE_COL_LAYER_BUCKET));

        // The byte reconstructs the whole parameter set the encoder used - the check that
        // catches a lane whose `sharp_apm` or `mixer_lr` the byte does not name (which
        // decodes here and dies at the container's first block).
        let mut built = adaptive_params(Model::V29, &p);
        built.sharp_apm = true;
        built.exp = SELECTOR_EXP;
        built.exp2 = LINE_COL_LAYER_EXP2;
        built.exp3 = MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET;
        let lane = payload_params(
            METHOD_CM_LINE_COL_LAYER_BUCKET,
            decoder_mem_bytes(&built.clamped()),
        )
        .expect("method 89 names a parameter record");
        assert_eq!(lane.model, built.model, "method 89's model");
        assert_eq!(lane.mem_bits, built.mem_bits, "method 89's mem_bits");
        assert_eq!(lane.exp, built.exp, "method 89's exp");
        assert_eq!(lane.exp2, built.exp2, "method 89's exp2");
        assert_eq!(lane.exp3, built.exp3, "method 89's exp3");
        assert_eq!(lane.sharp_apm, built.sharp_apm, "method 89's sharp_apm");
        assert_eq!(lane.adaptive, built.adaptive, "method 89's adaptive");
        assert_eq!(lane.mixer_lr, built.mixer_lr, "method 89's mixer_lr");
        assert_eq!(lane.rate, built.rate, "method 89's rate");
        assert_eq!(lane.match_conf, built.match_conf, "method 89's match_conf");
        assert_eq!(
            lane.sse_weights, built.sse_weights,
            "method 89's sse_weights"
        );
        assert_eq!(lane.big_match, built.big_match, "method 89's big_match");

        // Byte for byte the probe configuration: this is what makes the search that picked
        // the lane reproducible, and what stops the byte from drifting away from it.
        let mut probe = adaptive_params(Model::V29, &p);
        probe.sharp_apm = true;
        let as_probe = encode_experiment3(
            &data,
            &probe,
            SELECTOR_EXP,
            LINE_COL_LAYER_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET,
        );
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&as_probe, 4),
            "method 89 must be the probe configuration"
        );

        // Every bit it adds to 83 is live.
        let full = enc.len();
        for (bit, what) in [
            (0x01u16, "the second mixer layer"),
            (0x20, "the sparse pair"),
            (0x100, "the 16-bit indirect history"),
        ] {
            let without = encode_experiment3(
                &data,
                &probe,
                SELECTOR_EXP,
                LINE_COL_LAYER_EXP2 & !bit,
                MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET,
            );
            assert_ne!(
                without.len(),
                full,
                "with {what} clear the payload must differ"
            );
        }
        // And it is not a rename of 83: the bucket alone separates it from 83's lane.
        let no_bucket = encode_experiment3(
            &data,
            &probe,
            SELECTOR_EXP,
            LINE_COL_LAYER_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
        );
        assert_ne!(
            encode_line_col_mm_block(&data, &p).len(),
            no_bucket.len(),
            "the three bits must separate method 89 from method 83 as well"
        );
    }

    /// The line lane with the column contexts, the second first-layer mixer, the indirect
    /// word model and learned match confidence (method 82) must round-trip at `ultra`'s
    /// table size, must be its own payload rather than a rename of 78, and every one of
    /// the four switches it claims has to move bytes: a bit that is set in the parameter
    /// record but never read is exactly the failure this lane exists to close.
    #[test]
    fn the_line_column_method_round_trips_and_every_switch_it_carries_is_live() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| {
                let w = i.wrapping_mul(2654435761);
                b"abcdefghijklmnopqrstuvwxyz 
"[(w >> 13) as usize % 28]
            })
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 27,
            ..CmParams::max()
        });
        let enc = encode_line_col_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 82 decodes");
        assert_eq!(out, data, "method 82 must round-trip exactly");
        // The byte is the whole parameter set, and it names the lane it claims to be.
        let lane = payload_params(
            METHOD_CM_LINE_COL,
            decoder_mem_bytes(&{
                let mut q = adaptive_params(Model::V29, &p);
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_EXP2;
                q
            }),
        )
        .expect("method 82 names a parameter record");
        assert_eq!(lane.model, Model::V29);
        assert_eq!(
            lane.exp, SELECTOR_EXP,
            "the byte carries the sharpened selector"
        );
        assert_eq!(lane.exp2, LINE_COL_EXP2);
        assert!(lane.adaptive && lane.sharp_apm);
        // Not a rename of the lane it is built on, nor of the plain-counter line lane.
        let pair = encode_line_pair_block(&data, &p);
        assert_eq!(pair[0], METHOD_CM_LINE_PAIR);
        assert_ne!(enc, pair, "the four switches must change the payload");
        // Each of the four bits is live on its own: clearing one from the lane's own
        // switch word has to change the coded stream, or the bit is a comment.
        for (bit, name) in [
            (0x80u16, "column contexts"),
            (0x1000, "second first-layer mixer"),
            (0x4000, "indirect word model"),
            (0x2000, "learned match confidence"),
        ] {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            q.exp = SELECTOR_EXP;
            q.exp2 = LINE_COL_EXP2 & !bit;
            // The switch words travel in a probe payload, so the arm can be coded and
            // decoded at the same table size without inventing a second method byte.
            let without = encode_experiment3(&data, &q, q.exp, q.exp2, 0);
            let mut with = adaptive_params(Model::V29, &p);
            with.sharp_apm = true;
            with.exp = SELECTOR_EXP;
            with.exp2 = LINE_COL_EXP2;
            let with = encode_experiment3(&data, &with, with.exp, with.exp2, 0);
            assert_ne!(with, without, "{name} (`exp2` {bit:#06x}) must move bytes");
            let mut back = Vec::new();
            decode_block(&without, &mut back, data.len(), &p).expect("arm decodes");
            assert_eq!(back, data, "{name}: the arm must still round-trip");
        }
        // The declared memory prices the second mixer: `MIXER_BYTES_MAX` is a ceiling for
        // the first one, so a lane that allocates a second 32-bit weight vector has to
        // charge it or the reader divides its budget by a figure it does not hold.
        let mut no_mixer = lane;
        no_mixer.exp2 &= !0x1000;
        assert!(
            model_bytes(&lane) > model_bytes(&no_mixer),
            "the second first-layer mixer must be in the declared memory"
        );
        assert_eq!(
            mem_bits_from_declared(
                decoder_mem_bytes(&lane),
                lane.model,
                false,
                extra_table_bytes(lane.exp4, X86B_SHIPPED)
            ),
            27,
            "method 82 declares the pair slot, and the figure must recover 2^27"
        );
    }

    /// Method 84 must be the *probe configuration* the round-139 sweep measured, not
    /// merely a lane that looks like it.
    ///
    /// The sweep reached bits 5 and 8 by setting them in the probe channel's `exp2` word
    /// on method 83's lane - `[32][0x71B0][0xCC0]`, the row the table calls `s83_both` -
    /// and the number that justifies the id (-0.451 % pooled, -1.357 % on `binaries`) is
    /// the number for *those* bytes. The two payloads have different headers (the probe
    /// carries its three switch words and the table size, the shipped byte carries the
    /// byte figure the reader prices its budget from), so the coded body is what has to
    /// match, byte for byte.
    /// Method 88 is method 84's lane with exactly one thing changed: the shift the mixer's
    /// weight update uses, which becomes a function of the context's own visit count.
    ///
    /// The claim to pin is "one thing", so the test codes the *same* configuration twice
    /// and moves only that one thing. Both arms run `encode_body` with method 88's own
    /// parameter set; the second arm forces the schedule back to the defaults every other
    /// lane uses. If the two bodies are equal, the schedule is a comment; if either equals
    /// 84's body, the switch bit is a comment. Neither may hold.
    ///
    /// The schedule's *numbers* came from the probe channel's environment knobs
    /// (`CM_PROBE_LR_W1/W2/COOL`, `exp3` bit 14) over the seven 1 MiB middle slices at
    /// 2^27, pooled: -0.248 % for `(16, 255, 255)` against -0.154 % for `(4, 255, 255)`,
    /// -0.130 % for `(4, 64, 255)`, -0.093 % for `(4, 16, 255)` and -0.013 % for the
    /// "cool only" control. Those are the numbers in `LR_CTX_SCHED`'s doc comment; a test
    /// cannot re-price them without the corpora, so what it checks is that the id carries
    /// the winning row and that the row is what makes the payload.
    #[test]
    fn method_88_is_method_84_with_only_the_learning_rate_schedule_moved() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let lane_params = |schedule: Option<(u32, u32, u32)>| {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            q.exp = LINE_COL_MM_WIDE_LR_EXP;
            q.exp2 = LINE_COL_MM_WIDE_EXP2;
            q.exp3 = LINE_COL_MM_WIDE_EXP3;
            let (w1, w2, cool) = schedule.unwrap_or(LR_CTX_SCHED);
            q.lr_warm1 = w1;
            q.lr_warm2 = w2;
            q.lr_cool = cool;
            q
        };

        let enc = encode_line_col_mm_wide_lr_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LR);
        // The same configuration coded with the defaults every other lane uses.
        let defaulted = encode_body(
            &data,
            &lane_params(Some((4, 16, 96))),
            METHOD_CM_LINE_COL_MM_WIDE_LR,
        );
        // ... and its parent, whose switch word lacks the bit entirely.
        let m84 = encode_line_col_mm_wide_block(&data, &p);
        assert_eq!(m84[0], METHOD_CM_LINE_COL_MM_WIDE);
        assert_ne!(
            coded_body(&enc, 1),
            coded_body(&defaulted, 1),
            "the schedule must change the coded stream, or it is a comment"
        );
        assert_ne!(
            coded_body(&enc, 1),
            coded_body(&m84, 1),
            "the bit must change the coded stream, or it is a comment"
        );

        // The byte is the whole parameter set: the schedule comes back from the id, and
        // a lane that does not carry it is left on its defaults.
        let lane = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE_LR,
            decoder_mem_bytes(&lane_params(None)),
        )
        .expect("method 88 names a parameter record");
        assert_eq!(lane.model, Model::V29);
        assert_eq!(
            lane.exp, LINE_COL_MM_WIDE_LR_EXP,
            "84's first word plus the learning-rate bit"
        );
        assert_eq!(
            lane.exp2, LINE_COL_MM_WIDE_EXP2,
            "84's switch word, unchanged"
        );
        assert_eq!(
            lane.exp3, LINE_COL_MM_WIDE_EXP3,
            "84's third word, unchanged"
        );
        assert_eq!((lane.lr_warm1, lane.lr_warm2, lane.lr_cool), LR_CTX_SCHED);
        assert!(lane.adaptive && lane.sharp_apm);
        // ... and 84's record is left on the defaults, because 84's byte does not name the
        // schedule and the probe's `LR_CTX` bit - which does - is clear in it.
        let fresh = params_for_method(METHOD_CM_LINE_COL_MM_WIDE)
            .expect("method 84 names a parameter record");
        assert_eq!(
            (fresh.lr_warm1, fresh.lr_warm2, fresh.lr_cool),
            (4, 16, 96),
            "method 84 must keep the default schedule: its payloads do not carry 88's"
        );

        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 88 decodes");
        assert_eq!(out, data, "method 88 must round-trip exactly");
        // And the decoder's own reconstruction is what decodes it, not the caller's `p`.
        let mut out2 = Vec::new();
        decode_block(&enc, &mut out2, data.len(), &CmParams::max())
            .expect("method 88 decodes from the byte alone");
        assert_eq!(out2, data);
    }

    #[test]
    fn method_84_codes_the_probe_configuration_the_sweep_measured() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut probe_p = adaptive_params(Model::V29, &p);
        probe_p.sharp_apm = true;
        probe_p.exp = SELECTOR_EXP;
        probe_p.exp2 = LINE_COL_MM_WIDE_EXP2;
        // `MM_PROBE_V29` is the probe's model selector and is read by the encoder only:
        // it is what makes the sweep's lane method 83's model rather than V11's.
        probe_p.exp3 = MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2;
        let probe = encode_experiment3(&data, &probe_p, probe_p.exp, probe_p.exp2, probe_p.exp3);
        let enc = encode_line_col_mm_wide_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE);
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 4),
            "method 84 must code the body the sweep priced (`s83_both`)"
        );
        // It is not 83: the two switch bits have to move bytes on a block with repeats.
        let m83 = encode_line_col_mm_block(&data, &p);
        assert_ne!(m83, enc, "method 84 must differ from 83");
        // And the byte is the whole switch set: decoding derives what the encoder set.
        let lane = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE,
            decoder_mem_bytes(&{
                let mut q = adaptive_params(Model::V29, &p);
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_MM_WIDE_EXP2;
                q.exp3 = MM_CONTINUE | MM_CONTINUE2;
                q
            }),
        )
        .expect("method 84 names a parameter record");
        assert_eq!(lane.model, Model::V29);
        assert_eq!(lane.exp, SELECTOR_EXP);
        assert_eq!(lane.exp2, LINE_COL_MM_WIDE_EXP2);
        assert_eq!(lane.exp3, MM_CONTINUE | MM_CONTINUE2);
        assert!(lane.adaptive && lane.sharp_apm);
        // The 2 x 2^16 `ind16` table bit 8 allocates is in the declared memory, and the
        // figure still recovers the table size the encoder used (2^20 here).
        let mut no_ind16 = lane;
        no_ind16.exp2 &= !0x100;
        assert!(
            model_bytes(&lane) > model_bytes(&no_ind16),
            "the two-byte indirect history must be in the declared memory"
        );
        assert_eq!(
            mem_bits_from_declared(
                decoder_mem_bytes(&lane),
                lane.model,
                false,
                extra_table_bytes(lane.exp4, X86B_SHIPPED)
            ),
            20
        );
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 84 decodes");
        assert_eq!(out, data, "method 84 must round-trip exactly");
    }

    /// Method 91 must be the *probe configuration* the round-16 sweep measured, not a lane
    /// that merely resembles it.
    ///
    /// The sweep reached the long-context family through the probe channel's fourth switch
    /// word (`CM_EXP4` on a measurement probe), so the number that justifies the id -0.256 %
    /// pooled over six 1 MiB middle slices at 2^27 - is the number for *those* bytes. The
    /// two payloads have different headers (the probe carries four switch words and a table
    /// size, the shipped byte carries the byte figure the reader prices its budget from), so
    /// the coded body is what has to match.
    #[test]
    fn method_91_codes_the_probe_configuration_the_sweep_measured() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut probe_p = adaptive_params(Model::V29, &p);
        probe_p.sharp_apm = true;
        probe_p.exp = SELECTOR_EXP;
        probe_p.exp2 = LINE_COL_MM_WIDE_EXP2;
        // `MM_PROBE_V29` is the probe's model selector and is read by the encoder only: it
        // is what makes the sweep's lane method 84's model rather than V11's.
        probe_p.exp3 = MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2;
        let probe = encode_experiment4(
            &data,
            &probe_p,
            probe_p.exp,
            probe_p.exp2,
            probe_p.exp3,
            LINE_COL_MM_WIDE_LONG_EXP4,
        );
        let enc = encode_line_col_mm_wide_long_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LONG);
        // The probe header is `[41]`, four switch words and the table size; method 91's is
        // `[88]` and the declared byte figure.
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 5),
            "method 91 must code the body the sweep priced (`exp4` {LINE_COL_MM_WIDE_LONG_EXP4:#06x})"
        );
        // It is not 84: the long contexts have to move bytes on a block with repeats.
        let m84 = encode_line_col_mm_wide_block(&data, &p);
        assert_ne!(m84, enc, "method 91 must differ from 84");
        // And the byte is the whole switch set: decoding derives what the encoder set.
        let enc_lane = {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            q.exp = SELECTOR_EXP;
            q.exp2 = LINE_COL_MM_WIDE_EXP2;
            q.exp3 = MM_CONTINUE | MM_CONTINUE2;
            q.exp4 = LINE_COL_MM_WIDE_LONG_EXP4;
            q
        };
        let lane = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE_LONG,
            decoder_mem_bytes(&enc_lane),
        )
        .expect("method 91 names a parameter record");
        assert_eq!(lane.model, Model::V29);
        assert_eq!(lane.exp, SELECTOR_EXP);
        assert_eq!(lane.exp2, LINE_COL_MM_WIDE_EXP2);
        assert_eq!(lane.exp3, MM_CONTINUE | MM_CONTINUE2);
        assert_eq!(
            lane.exp4, LINE_COL_MM_WIDE_LONG_EXP4,
            "the fourth switch word is the method byte's, not the caller's"
        );
        assert!(lane.adaptive && lane.sharp_apm);
        // The dedicated long-context table is in the declared memory, and the figure still
        // recovers the counter size the encoder used.
        let mut no_long = lane;
        no_long.exp4 &= !LONG_DEDICATED;
        assert!(
            model_bytes(&lane) > model_bytes(&no_long),
            "the dedicated 2^22-slot table must be in the declared memory"
        );
        assert_eq!(
            decoder_mem_bytes(&lane) - decoder_mem_bytes(&no_long),
            (LONG_SLOTS * 2) as u64,
            "and it must be exactly the 8 MiB it allocates"
        );
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 91 decodes");
        assert_eq!(out, data, "method 91 must round-trip exactly");
    }

    /// Method 91's dedicated table is a *constant* term in the memory figure, so it has to be
    /// subtracted before the table size is recovered - at every geometry, including the 2^16
    /// floor where 8 MiB is 128 times the counter table itself.
    ///
    /// `mem_bits_from_declared` divides what is left of the declared figure by the slot
    /// width, and a term left in the dividend is read back as extra slots: without the
    /// subtraction, a 2^16 payload declares `4 * 2^16 + 8 MiB` and the decoder rebuilds a
    /// 2^21-slot table - a different model, the right number of wrong bytes, and `Ok`.
    #[test]
    fn method_91_recovers_its_counter_size_from_its_declared_memory_at_every_geometry() {
        let data = repeated_block();
        for bits in [16u32, 18, 20, 24, 27] {
            let p = CmParams::clamped(&CmParams {
                mem_bits: bits,
                ..CmParams::max()
            });
            let lane = {
                let mut q = adaptive_params(Model::V29, &p);
                q.sharp_apm = true;
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_MM_WIDE_EXP2;
                q.exp3 = MM_CONTINUE | MM_CONTINUE2;
                q.exp4 = LINE_COL_MM_WIDE_LONG_EXP4;
                q
            };
            let declared = decoder_mem_bytes(&lane);
            let back = payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG, declared)
                .expect("method 91 names a parameter record");
            assert_eq!(
                back.mem_bits, bits,
                "the declared figure must recover 2^{bits}"
            );
            // The whole loop: encode at this geometry, read the header back, decode.
            let enc = encode_line_col_mm_wide_long_block(&data, &p);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p)
                .unwrap_or_else(|e| panic!("method 91 at 2^{bits} does not decode: {e}"));
            assert_eq!(out, data, "method 91 must round-trip at 2^{bits}");
        }
    }

    /// Method 94 is method 91's lane with one more `exp4` bit, and the *only* difference the
    /// two ids may have is the layout of the dedicated table's slot: same model, same three
    /// switch words, same four long contexts.
    #[test]
    fn method_94_codes_the_probe_configuration_the_sweep_measured() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut probe_p = adaptive_params(Model::V29, &p);
        probe_p.sharp_apm = true;
        probe_p.exp = SELECTOR_EXP;
        probe_p.exp2 = LINE_COL_MM_WIDE_EXP2;
        probe_p.exp3 = MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2;
        let probe = encode_experiment4(
            &data,
            &probe_p,
            probe_p.exp,
            probe_p.exp2,
            probe_p.exp3,
            LINE_COL_MM_WIDE_LONG_FINE_EXP4,
        );
        let enc = encode_line_col_mm_wide_long_fine_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE);
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 5),
            "method 94 must code the body the sweep priced (`exp4` {LINE_COL_MM_WIDE_LONG_FINE_EXP4:#06x})"
        );
        // Every switch is 91's but the layout bit, and the byte is the whole switch set.
        let lane = {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            q.exp = SELECTOR_EXP;
            q.exp2 = LINE_COL_MM_WIDE_EXP2;
            q.exp3 = MM_CONTINUE | MM_CONTINUE2;
            q.exp4 = LINE_COL_MM_WIDE_LONG_FINE_EXP4;
            q
        };
        let back = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE,
            decoder_mem_bytes(&lane),
        )
        .expect("method 94 names a parameter record");
        assert_eq!(back.model, Model::V29);
        assert_eq!(back.exp, SELECTOR_EXP);
        assert_eq!(back.exp2, LINE_COL_MM_WIDE_EXP2);
        assert_eq!(back.exp3, MM_CONTINUE | MM_CONTINUE2);
        assert_eq!(back.exp4, LINE_COL_MM_WIDE_LONG_FINE_EXP4);
        assert_eq!(
            back.exp4 & !LONG_FINE,
            LINE_COL_MM_WIDE_LONG_EXP4,
            "94 differs from 91 in the layout bit and nothing else"
        );
        assert!(back.adaptive && back.sharp_apm);
        // The four-byte slot is what the declared figure prices, and it is exactly twice the
        // two-byte table 91 declares at the same geometry.
        assert_eq!(
            decoder_mem_bytes(&lane)
                - decoder_mem_bytes(&{
                    let mut q = lane;
                    q.exp4 = LINE_COL_MM_WIDE_LONG_EXP4;
                    q
                }),
            (LONG_SLOTS * 2) as u64,
            "the finer slot costs exactly one more 8 MiB"
        );
        assert_eq!(
            extra_table_bytes(lane.exp4, X86B_SHIPPED),
            LONG_TABLE_BYTES_FINE
        );
        // A block with repeats has to be worth the four bytes: the two ids must not agree.
        let m91 = encode_line_col_mm_wide_long_block(&data, &p);
        assert_ne!(
            coded_body(&m91, 1),
            coded_body(&enc, 1),
            "method 94 must differ from 91 on a block whose long contexts are revisited"
        );
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 94 decodes");
        assert_eq!(out, data, "method 94 must round-trip exactly");
    }

    /// Method 94's dedicated table is **twice** method 91's, so the constant term
    /// `mem_bits_from_declared` subtracts is twice: 16 MiB. A reader that subtracted 8 got
    /// a counter table one bit too large - the same failure 91's test guards, with the
    /// doubling in it. It is also the figure method 92 *does not* declare, which is what
    /// keeps the two ids apart on the wire even though they share the table.
    #[test]
    fn method_94_recovers_its_counter_size_from_its_declared_memory_at_every_geometry() {
        let data = repeated_block();
        for bits in [16u32, 18, 20, 24, 27] {
            let p = CmParams::clamped(&CmParams {
                mem_bits: bits,
                ..CmParams::max()
            });
            let lane = {
                let mut q = adaptive_params(Model::V29, &p);
                q.sharp_apm = true;
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_MM_WIDE_EXP2;
                q.exp3 = MM_CONTINUE | MM_CONTINUE2;
                q.exp4 = LINE_COL_MM_WIDE_LONG_FINE_EXP4;
                q
            };
            let declared = decoder_mem_bytes(&lane);
            let back = payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE, declared)
                .expect("method 94 names a parameter record");
            assert_eq!(
                back.mem_bits, bits,
                "the declared figure must recover 2^{bits}"
            );
            let enc = encode_line_col_mm_wide_long_fine_block(&data, &p);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p)
                .unwrap_or_else(|e| panic!("method 94 at 2^{bits} does not decode: {e}"));
            assert_eq!(out, data, "method 94 must round-trip at 2^{bits}");
        }
    }

    /// A probe payload with no long-context bit set must stay the three-word payload it has
    /// always been: no marker, no fourth word, byte for byte.
    ///
    /// That is what makes this round's `exp4 = 0` arm - the one every measurement in it calls
    /// "method 84" - the bytes the round-139 sweep measured, and it is why the fourth word is
    /// written behind a marker instead of unconditionally.
    #[test]
    fn a_probe_payload_without_a_long_context_is_the_three_word_payload_it_always_was() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut q = adaptive_params(Model::V29, &p);
        q.sharp_apm = true;
        q.exp = SELECTOR_EXP;
        q.exp2 = LINE_COL_MM_WIDE_EXP2;
        q.exp3 = MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2;
        let three = encode_experiment3(&data, &q, q.exp, q.exp2, q.exp3);
        let four = encode_experiment4(&data, &q, q.exp, q.exp2, q.exp3, 0);
        assert_eq!(three, four, "a zero fourth word must not be written");
        // Its `exp3` word has no marker: bit 15 was masked off by every earlier writer.
        let mut at = 1usize;
        let _exp = crate::varint::read_varint(&three, &mut at).expect("exp");
        let _exp2 = crate::varint::read_varint(&three, &mut at).expect("exp2");
        let exp3 = crate::varint::read_varint(&three, &mut at).expect("exp3");
        assert_eq!(
            exp3 & EXP3_HAS_EXP4 as u64,
            0,
            "no marker without a fourth word"
        );
        // With a bit set it does carry one, which is what tells the decoder to read it.
        let with = encode_experiment4(&data, &q, q.exp, q.exp2, q.exp3, LONG_DED8);
        let mut at = 1usize;
        let _exp = crate::varint::read_varint(&with, &mut at).expect("exp");
        let _exp2 = crate::varint::read_varint(&with, &mut at).expect("exp2");
        let exp3 = crate::varint::read_varint(&with, &mut at).expect("exp3");
        let exp4 = crate::varint::read_varint(&with, &mut at).expect("exp4");
        assert_eq!(exp3 & EXP3_HAS_EXP4 as u64, EXP3_HAS_EXP4 as u64);
        assert_eq!(exp4 as u16, LONG_DED8);
        // Both round-trip through the same decoder, which is what proves the marker is read
        // on the side that writes it.
        for payload in [&three, &with] {
            let mut out = Vec::new();
            decode_block(payload, &mut out, data.len(), &p).expect("probe payload decodes");
            assert_eq!(out, data, "probe payload must round-trip");
        }
    }

    /// Method 101 must be the *probe configuration its sweep priced*: 97's four switch
    /// words with `exp4` bit 15 set and the operand-size context in the slot. The probe
    /// writes the word into a payload; the shipped id derives it from the byte. If the two
    /// disagree by one bit or by which context the slot carries, the sweep measured a
    /// different lane from the one that ships - which is the failure this test exists for.
    #[test]
    fn method_101_codes_the_probe_configuration_its_sweep_measured() {
        // A code-shaped block whose prefixes carry the signal: `REX.W` forms, `0x66`
        // forms, a SIB with a displacement, a RIP-relative load, a `call rel32` and an
        // `imm32`. Synthetic on purpose - a fixture that depends on a corpus is not a pin.
        let mut data: Vec<u8> = Vec::new();
        for i in 0..500u32 {
            data.extend_from_slice(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
            data.extend_from_slice(&[0x66, 0x0F, 0xB6, 0xC0]); // movzx ax, al
            data.extend_from_slice(&[0x8B, 0x84, 0x24, (i & 0x7f) as u8, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0x48, 0x8B, 0x05, (i >> 8) as u8, 0x01, 0x00, 0x00]);
            data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0xB8, (i >> 3) as u8, 0x02, 0x00, 0x00]);
        }
        let mem = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let probe_p = adaptive_params(Model::V29, &mem);
        assert_eq!(
            probe_p.x86b_kind, X86B_SHIPPED,
            "the probe's default kind is the one that ships, or the sweep priced another lane"
        );
        let probe = encode_experiment4(
            &data,
            &probe_p,
            SELECTOR_EXP,
            LINE_COL_MM_WIDE_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
            LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4,
        );
        let enc = encode_line_col_mm_wide_long_x86_opsize_block(&data, &mem);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE);
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 5),
            "method 101 must code the body its sweep priced (exp4 {:#06x})",
            LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4
        );
        // Every switch word but the one bit is 97's, the context is the id's, and the
        // second-order slot has to *pay* on code or the id is not worth its pass.
        assert_eq!(
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE) & !X86_SECOND,
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86),
            "101 is 97's word plus one bit"
        );
        assert_eq!(
            method_x86b(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE),
            X86B_SHIPPED
        );
        assert_eq!(
            method_switches(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE),
            method_switches(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86),
            "the first two words are 97's"
        );
        assert_eq!(
            method_exp3(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE),
            method_exp3(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86),
            "the third word is 97's"
        );
        let m97 = encode_line_col_mm_wide_long_x86_block(&data, &mem);
        assert_ne!(enc, m97, "101 must differ from 97");
        assert!(
            enc.len() < m97.len(),
            "101 {} is not smaller than 97 {} on a code-shaped block",
            enc.len(),
            m97.len()
        );
        // The decoder rebuilds the same lane: the id's word, the id's context, the same
        // table - so the payload round-trips through the container's own entry point.
        let mut back = Vec::new();
        decode_block(&enc, &mut back, data.len(), &mem).expect("101 decodes");
        assert_eq!(back, data, "101 must round-trip");
    }

    /// The second-order slot with no context named is **exactly** 97's stream: the bit is
    /// a *slot*, and a slot that names nothing codes a zero input without touching the
    /// first layer's initial weight split.
    ///
    /// This is the pooled control this round's sweep reported as +0 B, as a unit test, and it
    /// is the reason `n_in` grows by one when the bit is set instead of being reserved
    /// against the gain: measured with the reservation, the empty slot read -267 B
    /// (-0.014 %) instead of zero (`the measurement log` section 151.2).
    #[test]
    fn the_second_order_slot_with_no_context_named_codes_what_97_codes() {
        let mut data: Vec<u8> = Vec::new();
        for i in 0..300u32 {
            data.extend_from_slice(&[0x48, 0x89, 0xE5]);
            data.extend_from_slice(&[0x8B, 0x84, 0x24, (i & 0x7f) as u8, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
        }
        let mem = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut p = adaptive_params(Model::V29, &mem);
        p.sharp_apm = true;
        p.exp = SELECTOR_EXP;
        p.exp2 = LINE_COL_MM_WIDE_EXP2;
        p.exp3 = MM_CONTINUE | MM_CONTINUE2;
        p.exp4 = LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4;
        p.x86b_kind = 0;
        let empty = encode_body(&data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE);
        let m97 = encode_line_col_mm_wide_long_x86_block(&data, &mem);
        assert_eq!(
            coded_body(&empty, 1),
            coded_body(&m97, 1),
            "a reserved-but-empty slot must not move one byte"
        );
        // And with a context named it does move one, in the smaller direction.
        p.x86b_kind = X86B_SHIPPED;
        let named = encode_body(&data, &p, METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE);
        assert!(
            named.len() < m97.len(),
            "the operand-size context must pay on code: {} against {}",
            named.len(),
            m97.len()
        );
    }

    /// What 101 costs the *reader*, in bytes: one mixer input, and no table.
    #[test]
    fn method_101_declares_97s_memory_and_prices_one_more_input() {
        let mem = CmParams::clamped(&CmParams {
            mem_bits: 27,
            ..CmParams::max()
        });
        let m97 = encode_line_col_mm_wide_long_x86_block(&repeated_block(), &mem);
        let m101 = encode_line_col_mm_wide_long_x86_opsize_block(&repeated_block(), &mem);
        // The *declaration* - the figure inside the payload, from which the reader
        // recovers the table size - is 97's to the byte, because 101 allocates no table.
        let p97 = payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86, declared_memory(&m97))
            .expect("97's lane");
        let p101 = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_OPSIZE,
            declared_memory(&m101),
        )
        .expect("101's lane");
        assert_eq!(p97.mem_bits, mem.mem_bits, "the fixture's own table size");
        assert_eq!(
            p97.mem_bits, p101.mem_bits,
            "101 recovers the same table size as 97"
        );
        assert_eq!(
            decoder_mem_bytes(&p97),
            decoder_mem_bytes(&p101),
            "101 allocates no table, so it declares exactly what 97 declares"
        );
        // What the *reader* prices is one mixer input more, on 32,768 contexts.
        assert_eq!(
            declared_memory(&m101) - declared_memory(&m97),
            (X86_SECOND_WINDOW * 32_768 * 4) as u64,
            "one more mixer input, and not a table"
        );
        assert_eq!(
            model_bytes(&p101) - model_bytes(&p97),
            (X86_SECOND_WINDOW * 32_768 * 4) as u64,
            "`model_bytes` is where the window is priced, and it agrees"
        );
    }

    /// Method 92 must be the *probe configuration* its sweep measured - 91's lane plus
    /// `AGREE_APM` and nothing else - and its 49 KiB stage must not move the declared
    /// memory: it is an APM, and `model_bytes` charges that family a ceiling.
    /// Method 97 *is* the probe configuration its slice sweep priced: same `V29` model,
    /// same four switch words with `exp4` bit 11 set, and no extra header. The probe
    /// writes the switch words into the payload; the shipped id derives them from the
    /// byte. If the two disagree by one bit, the sweep measured a different lane from the
    /// one that ships - which is the failure this test exists for.
    #[test]
    fn method_97_codes_the_probe_configuration_its_sweep_measured() {
        // A block with genuine x86 structure in it: two-byte and three-byte opcodes, a
        // REX prefix, a SIB with a displacement, and a `call rel32` to make the sweep
        // leave `START`. Synthetic on purpose - a fixture that depends on a corpus is not
        // a pin.
        let mut data: Vec<u8> = Vec::new();
        for i in 0..600u32 {
            data.extend_from_slice(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
            data.extend_from_slice(&[0x8B, 0x84, 0x24, (i & 0x7f) as u8, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0x0F, 0xB6, 0xC0]); // movzx eax, al
            data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0x05, (i >> 8) as u8, 0x01, 0x00, 0x00]);
        }
        let mem = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let probe_p = adaptive_params(Model::V29, &mem);
        let probe = encode_experiment4(
            &data,
            &probe_p,
            SELECTOR_EXP,
            LINE_COL_MM_WIDE_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
            LINE_COL_MM_WIDE_LONG_X86_EXP4,
        );
        let enc = encode_line_col_mm_wide_long_x86_block(&data, &mem);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_X86);
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 5),
            "method 97 must code the body its sweep priced (exp4 {:#06x})",
            LINE_COL_MM_WIDE_LONG_X86_EXP4
        );
        // The x86 window apart from 92's lane, and it has to move bytes on code - and be
        // *smaller*, or the id is not worth its pass.
        let m92 = encode_line_col_mm_wide_long_agree_block(&data, &mem);
        assert_ne!(m92, enc, "method 97 must differ from 92");
        assert!(
            enc.len() < m92.len(),
            "97 {} is not smaller than 92 {} on a code-shaped block",
            enc.len(),
            m92.len()
        );
        // The byte is the whole switch set: the decoder derives `exp4` from it, so a
        // payload and its reader cannot disagree about whether the window is on.
        assert_eq!(
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86),
            LINE_COL_MM_WIDE_LONG_X86_EXP4
        );
        assert_eq!(
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86)
                & !method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_FINE),
            AGREE_APM | X86_ROLE | X86_CALLCOL | X86_ALIGN,
            "97 is 94's word plus the agreement stage and exactly the three x86 bits it ships"
        );
        // Round-trip through the container's own entry point.
        let mut back = Vec::new();
        decode_block(&enc, &mut back, data.len(), &mem).expect("97 decodes");
        assert_eq!(back, data, "method 97 round-trips");
    }

    /// The window is inert on a lane that sets none of its bits - the gain fix exists for
    /// exactly this and it is the property that lets a probe exist in a shipped file at all.
    #[test]
    fn a_lane_without_an_x86_bit_codes_exactly_what_it_coded_before() {
        let data = repeated_block();
        let mem = CmParams::clamped(&CmParams {
            mem_bits: 18,
            ..CmParams::max()
        });
        // The same lane through the probe channel with and without `X86_MASK` in
        // `EXP4_ASSIGNED`'s masking path: `encode_experiment3` writes no fourth word, so
        // it is the shape a payload written before the window existed has.
        let p = adaptive_params(Model::V29, &mem);
        let three = encode_experiment3(
            &data,
            &p,
            p.exp,
            LINE_COL_MM_WIDE_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
        );
        let four = encode_experiment4(
            &data,
            &p,
            p.exp,
            LINE_COL_MM_WIDE_EXP2,
            MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2,
            0,
        );
        assert_eq!(three, four, "a zero fourth word is not written at all");
        // And `exp4` may not carry a bit the decoder does not accept.
        assert_eq!(
            X86_MASK & !EXP4_ASSIGNED,
            0,
            "every x86 bit has to be inside the word the decoder accepts"
        );
    }

    #[test]
    fn method_92_codes_the_probe_configuration_its_sweep_measured() {
        let data = repeated_block();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 20,
            ..CmParams::max()
        });
        let mut probe_p = adaptive_params(Model::V29, &p);
        probe_p.sharp_apm = true;
        probe_p.exp = SELECTOR_EXP;
        probe_p.exp2 = LINE_COL_MM_WIDE_EXP2;
        probe_p.exp3 = MM_PROBE_V29 | MM_CONTINUE | MM_CONTINUE2;
        let probe = encode_experiment4(
            &data,
            &probe_p,
            probe_p.exp,
            probe_p.exp2,
            probe_p.exp3,
            LINE_COL_MM_WIDE_LONG_AGREE_EXP4,
        );
        let enc = encode_line_col_mm_wide_long_agree_block(&data, &p);
        assert_eq!(enc[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE);
        assert_eq!(
            coded_body(&enc, 1),
            coded_body(&probe, 5),
            "method 92 must code the body its sweep priced (exp4 {:#06x})",
            LINE_COL_MM_WIDE_LONG_AGREE_EXP4
        );
        // One stage apart from 91, and the stage has to move bytes on repeat-heavy input.
        let m91 = encode_line_col_mm_wide_long_block(&data, &p);
        assert_ne!(m91, enc, "method 92 must differ from 91");
        // The byte is the whole switch set.
        let enc_lane = {
            let mut q = adaptive_params(Model::V29, &p);
            q.sharp_apm = true;
            q.exp = SELECTOR_EXP;
            q.exp2 = LINE_COL_MM_WIDE_EXP2;
            q.exp3 = MM_CONTINUE | MM_CONTINUE2;
            q.exp4 = LINE_COL_MM_WIDE_LONG_EXP4;
            q
        };
        let lane = payload_params(
            METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE,
            decoder_mem_bytes(&enc_lane),
        )
        .expect("method 92 names a parameter record");
        assert_eq!(lane.model, Model::V29);
        assert_eq!(lane.exp, SELECTOR_EXP);
        assert_eq!(lane.exp2, LINE_COL_MM_WIDE_EXP2);
        assert_eq!(lane.exp3, MM_CONTINUE | MM_CONTINUE2);
        assert_eq!(
            lane.exp4,
            LINE_COL_MM_WIDE_LONG_EXP4 | AGREE_APM,
            "the fourth switch word is the method byte's, not the caller's"
        );
        assert!(lane.adaptive && lane.sharp_apm);
        // The stage costs 49 KiB and `model_bytes` already charges the APM family 4 MiB,
        // so the two ids must declare the *same* figure - if this moves, the reader's
        // budget for a 92 block is being divided by a number the writer never reserved.
        assert_eq!(
            decoder_mem_bytes(&lane),
            decoder_mem_bytes(&enc_lane),
            "the agreement stage must not move the declared memory"
        );
        // The shipped key is three codes wide: 768 cells of 33 two-byte buckets.
        assert_eq!(AGREE_CTXS, 3 * 256, "three codes per partial byte");
        assert_eq!(
            AGREE_CTXS * 33 * 2,
            50_688,
            "the stage's own table, in bytes"
        );
        assert!(
            (AGREE_CTXS * 33 * 2) as u64 <= MIXER_BYTES_MAX,
            "and it has to fit the ceiling that prices it"
        );
        // Decode the way the container does.
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).expect("method 92 decodes");
        assert_eq!(out, data, "method 92 must round-trip exactly");
    }

    /// The audit this round started from, as an assertion: the switch bits a *shipped*
    /// method byte can reach.
    ///
    /// `exp` and `exp2` are the probe channel's words - every bit of them was built for a
    /// sweep, and a bit that no method byte sets is a capability an archive cannot name.
    /// The two sets below are the whole of what the format reaches today; a lane that
    /// starts setting another bit has to move its bit into this test and its row into
    /// `the format definition` §5.1.3, which is the point.
    #[test]
    fn the_switch_bits_a_shipped_method_byte_reaches_are_exactly_these() {
        let mut exp = 0u16;
        let mut exp2 = 0u16;
        let mut exp3 = 0u16;
        let mut exp4 = 0u16;
        for m in 0..=255u8 {
            if model_for_method(m).is_err() && params_for_method(m).is_none() {
                continue;
            }
            let mut p = params_for_method(m).unwrap_or_else(CmParams::max);
            if let Ok(model) = model_for_method(m) {
                p.model = model;
            }
            if let Some((e, e2)) = method_switches(m) {
                p.exp = e;
                p.exp2 = e2;
            }
            exp |= p.exp;
            exp2 |= p.exp2;
            exp3 |= method_exp3(m);
            exp4 |= method_exp4(m);
        }
        // exp: bit 4 (state counters), 5 (sharpened mixer selector), 6 (pair counters),
        // 8 (the match-byte SSE stage), 14 (the per-context learning rate, which took the
        // bit a match-length SSE stage had been priced on). Every other bit belongs to
        // `METHOD_CM_EXPERIMENT` alone:
        // 0/10/11/12 (match table sizes), 1 (2048-way mixer), 2 (ten SSE buckets),
        // 3 (mixer warm-up), 7 (the binary lane's V6 contexts), 9 (SSE weight knob).
        assert_eq!(exp, 0x0170 | LR_CTX, "the `exp` bits a shipped byte sets");
        assert_eq!(
            LINE_COL_MM_WIDE_LR_EXP & !LR_CTX,
            SELECTOR_EXP,
            "method 88 adds exactly the learning-rate bit to 84's first word"
        );
        // exp2: bit 0 (second mixer layer), 4 (indirect model), method 82's four, and
        // the two method 89 added to them - 5 (the sparse pair) and 8 (the two-byte
        // indirect). The rest are still probe-only: 1/2 (the two extra SSE stages, which
        // only exist *inside* the second layer - see `predict`: measured on their own
        // they leave the payload byte-identical on all fourteen slices and under bit 0
        // they cost 1,841 bytes, which is why method 89 does not set them), 3 (V26's
        // orders), 6 (early count discount), 9/10 (eight-bit counters), 11 (their shift).
        assert_eq!(
            exp2,
            0x1 | 0x10 | LINE_COL_EXP2 | 0x20 | 0x100 | LINE_COL_LAYER_EXP2,
            "the `exp2` bits a shipped byte sets"
        );
        assert_eq!(
            LINE_COL_LAYER_EXP2 & !LINE_COL_EXP2,
            0x01 | 0x20 | 0x100,
            "method 89's word is 82's plus the layer, the sparse pair and the 16-bit indirect"
        );
        assert_eq!(
            LINE_COL_EXP2 & !(0x80 | 0x1000 | 0x2000 | 0x4000),
            0x10,
            "method 82's own word is the indirect model plus the four switches"
        );
        assert_eq!(
            LINE_COL_MM_WIDE_EXP2 & !(0x20 | 0x100),
            LINE_COL_EXP2,
            "method 84 adds exactly the two bits above to 83's word"
        );
        // The third word was not asserted here until method 88 made it reachable from an
        // archive at all. It is the match-model switches (7, 10, 12, 13) and nothing
        // else: bits 0-2 are the rate experiments, 3-6 their offsets, 8-9
        // `MM_VERIFY_MASK` and 11 the probe's model selector, none of which any shipped
        // byte sets, and 14 is `MM_PROBE_BIG`, probe-only. That leaves the third word
        // full, which is why the per-context learning rate lives in `exp` bit 14 and the
        // long contexts need a fourth word. Bit 15 is that word's marker, not a switch, so
        // a shipped payload's third word never exceeds `0x7fff`.
        assert_eq!(
            exp3,
            MM_CONTINUE | MM_CONTINUE2 | MM_BUCKET,
            "the `exp3` bits a shipped byte sets"
        );
        assert_eq!(
            MM_BUCKET2 & exp3,
            0,
            "the two-way bucket (bit 13) is still probe-only: no id sets it"
        );
        // exp4, the fourth word, exists because the first three are full. Five ids read
        // it. Method 91 sets 0 (order-8 through the shared table), 2 (the word prefix), 3
        // (the (2,4,8) skip-gram) and 4 (order-8 in the table of its own); method 92 adds
        // bit 6, the agreement stage; method 94 adds bit 7 instead - that dedicated
        // table's slot grown from two bytes to four, with a 20-bit count; method 97 adds
        // bits 11, 12 and 14 - the causal x86-64 role context, the call-operand column and
        // the previous-instruction column. (93, the log-template lane, replaces the coded
        // body and sets no fourth-word bit at all.) The rest stay probe-only: 1 and 5
        // (order-12 through the shared table and in the dedicated one - both measured and
        // rejected in an earlier sweep, 119.5), 8, 9 and 10 - the other three layouts of the
        // dedicated slot, priced in an earlier sweep (123) and not shipped - and **13**, the
        // region class, which an earlier sweep priced at -0.121 % alone and -0.004 % on top of the
        // three that ship. Bit 15 - the last bit of the word - is method 101's
        // second-order instruction slot, and it was the only unassigned bit left, which is
        // why an earlier sweep had to choose one second-order context and could not ship four.
        assert_eq!(
            exp4,
            LONG_ORDER8
                | WORD_POS
                | SKIP_248
                | LONG_DED8
                | AGREE_APM
                | LONG_FINE_COUNT
                | X86_ROLE
                | X86_CALLCOL
                | X86_ALIGN
                | X86_SECOND,
            "the `exp4` bits a shipped byte sets"
        );
        assert_eq!(
            EXP4_ASSIGNED, 0xffff,
            "the fourth word is full: every bit is either a switch, a layout or the slot"
        );
        assert_eq!(
            LINE_COL_MM_WIDE_LONG_X86_OPSIZE_EXP4 & !LINE_COL_MM_WIDE_LONG_X86_EXP4,
            X86_SECOND,
            "method 101 adds exactly the second-order slot to 97's word"
        );
        assert_eq!(
            exp4 & !LONG_FINE_COUNT,
            LINE_COL_MM_WIDE_LONG_EXP4
                | AGREE_APM
                | X86_ROLE
                | X86_CALLCOL
                | X86_ALIGN
                | X86_SECOND,
            "91/92 and then 101 are the whole of what reaches the fourth word without a finer slot"
        );
        assert_eq!(
            exp4 & !AGREE_APM,
            LINE_COL_MM_WIDE_LONG_EXP4
                | LONG_FINE_COUNT
                | X86_ROLE
                | X86_CALLCOL
                | X86_ALIGN
                | X86_SECOND,
            "method 94 is the finer layout and not the agreement stage"
        );
        assert_eq!(
            LINE_COL_MM_WIDE_LONG_X86_EXP4 & !LINE_COL_MM_WIDE_LONG_FINE_EXP4,
            AGREE_APM | X86_ROLE | X86_CALLCOL | X86_ALIGN,
            "method 97 is 94's word plus the agreement stage and the three x86 slots that ship"
        );
        assert_eq!(
            X86_REGION & exp4,
            0,
            "the region class (bit 13) is probe-only: no id sets it"
        );
        assert_eq!(
            LINE_COL_MM_WIDE_LONG_FINE_EXP4 & !LINE_COL_MM_WIDE_LONG_EXP4,
            LONG_FINE_COUNT,
            "method 94 adds exactly the finer layout to 91's word"
        );
        assert_eq!(
            LINE_COL_MM_WIDE_LONG_AGREE_EXP4 & LONG_FINE,
            0,
            "the agreement stage is not a finer layout: both ids hold the same table, at one width"
        );
        assert_eq!(
            exp4 & (LONG_FINE_PAIR | LONG_FINE_COUNT_MRATE | LONG_FINE_PLAIN),
            0,
            "the counter pair, the model-rate count and the 16-bit probability are probe-only"
        );
        assert_eq!(
            exp4 & (LONG_ORDER12 | LONG_DED12),
            0,
            "order-12 is probe-only: every set carrying it lost to the same set without it"
        );
    }

    /// Every lane whose payload declares the 2^24 match tables has to round-trip through
    /// the encoder that writes it, and `method_big_match` has to agree with that encoder.
    ///
    /// The pin table above cannot catch this: it builds each payload from the *method
    /// byte* (`params`/`build` derive `big_match` from `method_big_match`), so a byte
    /// whose encoder disagrees with that table is pinned as a payload the encoder never
    /// writes - and the disagreement surfaces only when a caller uses the encoder and the
    /// decoder builds a different model. That is exactly what method 67 did: an earlier sweep
    /// dead-lane audit found `encode_pair_layer_bm_block` setting `big_match` while
    /// `method_big_match` did not list 67, so its payload declared 2^24 match slots,
    /// `mem_bits_from_declared` subtracted the 2^20 term, and the table size came out two
    /// bits too large - the block decoded to rubbish and then ran the range coder out of
    /// input (`Truncated`). Nothing wrote the byte, so no archive was ever wrong; the
    /// public encoder was.
    #[test]
    fn every_lane_that_declares_the_large_match_tables_round_trips_through_its_encoder() {
        let data: Vec<u8> = (0..20_000u32)
            .map(|i| {
                let w = i.wrapping_mul(2654435761);
                b"abcdefghijklmnopqrstuvwxyz 0123456789\n"[(w >> 13) as usize % 37]
            })
            .collect();
        let p = CmParams::clamped(&CmParams {
            mem_bits: 22,
            ..CmParams::max()
        });
        // (byte, payload, does its encoder declare the 2^24 tables?)
        let lanes: [(u8, Vec<u8>, bool); 8] = [
            (
                METHOD_CM_TUNED_V20_PAIR_BM,
                encode_tuned_v20_pair_bm_block(&data, &p),
                true,
            ),
            (
                METHOD_CM_TUNED_V24_PAIR_BM,
                encode_tuned_v24_pair_bm_block(&data, &p),
                true,
            ),
            (
                METHOD_CM_TUNED_V25_PAIR_BM_STATE,
                encode_tuned_v25_state_pair_bm_block(&data, &p),
                true,
            ),
            (
                METHOD_CM_PAIR_LAYER,
                encode_pair_layer_block(&data, &p),
                false,
            ),
            (
                METHOD_CM_PAIR_LAYER_BM,
                encode_pair_layer_bm_block(&data, &p),
                true,
            ),
            (
                METHOD_CM_SECOND_LAYER,
                encode_second_layer_block(&data, &p, false),
                false,
            ),
            (
                METHOD_CM_SECOND_LAYER_BM,
                encode_second_layer_block(&data, &p, true),
                true,
            ),
            (
                METHOD_CM_LINE_LAYER_BM,
                encode_line_layer_block(&data, &p, true),
                true,
            ),
        ];
        for (method, payload, big) in lanes {
            assert_eq!(payload[0], method, "the encoder names its own byte");
            // The byte is the whole statement: the decoder derives the table size from
            // this predicate, so it has to be the table the encoder built.
            assert_eq!(
                method_big_match(method),
                big,
                "method {method}: the byte must declare the tables its encoder used"
            );
            let mut out = Vec::new();
            decode_block_with_dicts(&payload, &mut out, data.len(), &CmParams::max(), &|_| None)
                .unwrap_or_else(|e| {
                    panic!("method {method}: the encoder's payload does not decode: {e}")
                });
            assert_eq!(out, data, "method {method} must round-trip exactly");
        }
        // The two lanes that share a model and differ only in the tables are both
        // readable and are not the same payload.
        assert_ne!(
            encode_pair_layer_block(&data, &p),
            encode_pair_layer_bm_block(&data, &p),
            "66 and 67 differ in the match tables, so they cannot be the same payload"
        );
    }

    /// A block primed with the tail of its predecessor must round-trip through the
    /// dictionary decoder, and must beat the same model coded cold on a continuation -
    /// otherwise the container's candidate would be paying a model pass for nothing.
    #[test]
    fn the_primed_pair_method_round_trips_and_beats_cold_on_a_continuation() {
        // Two halves of one pseudo-document: same vocabulary and phrasing throughout,
        // so the second half is what a block boundary inside a real file looks like.
        const WORDS: [&str; 12] = [
            "the", "of", "and", "archive", "block", "model", "context", "byte", "ratio", "window",
            "stream", "entropy",
        ];
        let mut x = 0x9E37_79B9u32;
        let mut doc = Vec::new();
        while doc.len() < 48_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            doc.extend_from_slice(WORDS[(x >> 7) as usize % WORDS.len()].as_bytes());
            doc.push(b' ');
            if x & 7 == 0 {
                doc.push(b'.');
                doc.push(b'\n');
            }
        }
        let (a, b) = doc.split_at(doc.len() / 2);
        let p = CmParams::clamped(&CmParams {
            mem_bits: 18,
            ..CmParams::max()
        });

        let enc = encode_dict_pair_block(b, &p, a, 3);
        assert_eq!(
            enc[0], METHOD_CM_DICT_PAIR,
            "the payload must name method 56"
        );
        let mut out = Vec::new();
        decode_block_with_dicts(&enc, &mut out, b.len(), &p, &|id| {
            if id == 3 {
                Some(a)
            } else {
                None
            }
        })
        .expect("primed payload decodes");
        assert_eq!(out, b, "the primed block must round-trip exactly");

        let cold = encode_tuned_v20_pair_block(b, &p);
        assert!(
            enc.len() < cold.len(),
            "priming must beat cold on a continuation: {} against {}",
            enc.len(),
            cold.len()
        );

        // A dictionary id the reader cannot resolve is a refusal, not a guess.
        let mut sink = Vec::new();
        assert!(decode_block_with_dicts(&enc, &mut sink, b.len(), &p, &|_| None).is_err());
        assert!(sink.is_empty(), "a refused payload must not emit bytes");
    }

    /// The counter mode is resolved once per bit (`feed`/`train` branch on `ctr()`)
    /// instead of once per input (`p0`/`bump`), so pin both halves of that: which arm
    /// each shipped model lands in, and that the arm's reader and writer move the one
    /// table `CmModel::new` allocated for it. An arm that picked the wrong table would
    /// decode to the right length and the wrong bytes.
    #[test]
    fn counter_mode_resolves_to_the_table_the_model_allocated() {
        // pair slot, plain table (count-based and fixed shift), state counters, and
        // the probe channel's eight-bit counters.
        let cases = [
            (Model::V20, true, 0u16, Ctr::Pair),
            (Model::V11, true, 0, Ctr::Tab),
            (Model::V2, false, 0, Ctr::Tab),
            (Model::V17, true, 0, Ctr::Other),
            (Model::V2, false, 0x400, Ctr::Other),
        ];
        for (model, adaptive, exp2, want) in cases {
            let mut p = CmParams::max();
            p.mem_bits = 16;
            p.model = model;
            p.adaptive = adaptive;
            p.exp2 = exp2;
            let mut m = CmModel::new(&p);
            assert_eq!(m.ctr(), want, "{model:?} exp2={exp2:#x}");

            let idx = 1234usize;
            let g = 3usize;
            let before_t = m.t.get(idx).copied();
            let before_state = m.t_state.get(idx).copied();
            let before_t8 = m.t8.get(idx).copied();
            let before_sm = m.sm[g * 256];
            let before_read = match want {
                Ctr::Pair => PairRead::read(&m, idx, g),
                Ctr::Tab => TabRead::read(&m, idx, g),
                Ctr::Other => GenericRead::read(&m, idx, g),
            };
            match want {
                Ctr::Pair => PairWrite::write(&mut m, idx, 1, g),
                Ctr::Tab => TabWrite::write(&mut m, idx, 1, g),
                Ctr::Other => GenericWrite::write(&mut m, idx, 1, g),
            }
            let after_read = match want {
                Ctr::Pair => PairRead::read(&m, idx, g),
                Ctr::Tab => TabRead::read(&m, idx, g),
                Ctr::Other => GenericRead::read(&m, idx, g),
            };
            match want {
                // Both probability counters move directly, so the read rises.
                Ctr::Pair => {
                    assert!(
                        after_read > before_read,
                        "{model:?}: {before_read} -> {after_read}"
                    );
                    assert_ne!(m.t_pair[idx], 1 << 15, "pair slot untouched");
                    assert_eq!(m.t.get(idx).copied(), before_t, "pair arm wrote `t`");
                    assert_eq!(m.t_state.get(idx).copied(), before_state);
                }
                Ctr::Tab => {
                    assert!(
                        after_read > before_read,
                        "{model:?}: {before_read} -> {after_read}"
                    );
                    assert_ne!(m.t[idx], 32768, "counter untouched");
                    assert_eq!(m.t_state.get(idx).copied(), before_state);
                    assert_eq!(m.t8.get(idx).copied(), before_t8);
                }
                // The two generic tables are indices into a StateMap, so the read at
                // the *next* index stays at even odds and the storage is what moves.
                Ctr::Other => {
                    if m.state_mode {
                        assert_ne!(m.t_state[idx], 0, "state pair untouched");
                        assert!(m.sm[g * 256] > before_sm, "StateMap untouched");
                    } else {
                        assert_ne!(m.t8[idx], 128, "eight-bit counter untouched");
                    }
                    assert_eq!(m.t.get(idx).copied(), before_t, "generic arm wrote `t`");
                    assert!(after_read >= 1);
                }
            }
        }
    }

    /// A primed pair payload declares the counter table it was coded with, so the
    /// caller's `CmParams` may not move it.
    ///
    /// The decoder derived the size from the declaration and then clamped it to the
    /// caller's `mem_bits`, which is what `codec` passes as `CmParams::wide()`
    /// (2^24) on every extraction: a method-56 block written at 2^18 rebuilt a 2^24
    /// table and came back `Err(Truncated)` - the block was unreadable although its own
    /// header named the table exactly. Same invariant the method-7 branch below it
    /// already had, and the same one `payload_params` enforces for every other method.
    #[test]
    fn a_primed_pair_payload_decodes_at_the_table_it_declares() {
        let dict: Vec<u8> = (0..900)
            .flat_map(|i| {
                format!(
                    "<row n=\"{i}\" field=\"alpha beta gamma\" value=\"{}\"/>\n",
                    i % 13
                )
                .into_bytes()
            })
            .collect();
        let data = &dict[6000..6000 + 3000];
        let mut small = CmParams::max();
        small.mem_bits = 18;
        let enc = encode_dict_pair_block(data, &small, &dict, 7);
        assert_eq!(enc[0], METHOD_CM_DICT_PAIR, "expected a primed payload");
        for mem_bits in [16u32, 18, 24, 27] {
            let mut p = CmParams::wide();
            p.mem_bits = mem_bits;
            let mut out = Vec::new();
            decode_block_with_dicts(&enc, &mut out, data.len(), &p, &|_| Some(&dict))
                .unwrap_or_else(|e| panic!("decode with a caller at 2^{mem_bits}: {e:?}"));
            assert!(
                out == data,
                "caller mem_bits {mem_bits} decoded wrong bytes"
            );
        }
    }

    /// The learned match confidence (`exp2` bit 13) has to learn.
    ///
    /// Its update was gated on the input slot being non-zero, and that slot holds
    /// `stretch(p)` of the learned probability - which is *zero* while the slot sits at
    /// even odds, the value `CmModel::new` fills it with. The first visit to every slot
    /// therefore skipped the only code that could ever have changed it, and the whole
    /// switch measured nothing: the feature was a constant 0 input that the mixer learns
    /// to ignore, and every probe run reported it as worthless.
    #[test]
    fn the_learned_match_confidence_is_trained() {
        let mut p = CmParams::max();
        p.mem_bits = 16;
        p.exp2 = 0x2000;
        let mut m = CmModel::new(&p);
        let data = b"the quick brown fox jumps over the lazy dog, and again: ".repeat(8);
        m.prime(&data);
        assert!(
            m.sm_match.iter().any(|&v| v != 32768),
            "every learned-confidence slot is still at even odds after {} primed bytes",
            data.len()
        );
    }

    /// Every switch that writes into the ten-slot window has to widen the mixer.
    ///
    /// `exp2` bit 14 (the indirect word model) writes its input at `base + 8`, but the
    /// mask that grows `n_in` by the window only listed bits 4-8, so the mixer's weight
    /// stride stopped at `base` and the input was computed, trained and dropped on the
    /// floor. `Mixer::mix` reads `inputs[..n]` only, so a slot at or past `n` cannot
    /// reach the prediction.
    #[test]
    fn the_indirect_word_input_reaches_the_mixer() {
        // Every switch that owns a slot in the window, and the last slot it writes.
        for (exp2, last) in [
            (0x10u16, 1usize),
            (0x20, 3),
            (0x80, 5),
            (0x100, 6),
            (0x4000, 8),
        ] {
            let mut p = CmParams::max();
            p.mem_bits = 16;
            p.exp2 = exp2;
            let mut m = CmModel::new(&p);
            m.new_byte(b"abcdefgh", 0);
            m.predict();
            let slot = m.base_exp + last;
            assert!(
                slot < m.mixer.n,
                "exp2 {exp2:#x} writes input {slot} but the mixer reads only {}",
                m.mixer.n
            );
            m.mixer.inputs[slot] = -2000;
            let a = m.mixer.mix(m.tb, 0);
            m.mixer.inputs[slot] = 2000;
            let b = m.mixer.mix(m.tb, 0);
            assert_ne!(a, b, "exp2 {exp2:#x}: its input cannot move the mixer");
        }
    }

    /// The second mixer (`exp2` bit 12) has to be handed the vector `feed` built.
    ///
    /// `Mixer::mix` reads `inputs[..n]`, and every mixer owns its own array, so a second
    /// mixer that is allocated and mixed but never given the vector mixes zeros: its
    /// output is `squash(0)` on every bit in every context, whatever its weights learn.
    #[test]
    fn the_second_mixer_reads_the_input_vector() {
        let mut p = CmParams::max();
        p.mem_bits = 16;
        p.exp2 = 0x1000;
        let mut m = CmModel::new(&p);
        m.new_byte(b"abcdefgh", 0);
        m.predict();
        let n = m.mixer_b.n;
        assert_eq!(
            m.mixer_b.inputs[..n],
            m.mixer.inputs[..n],
            "the second mixer was not handed the vector the first one mixed"
        );
        // And the vector has to be live: same weights, opposite inputs, two answers.
        m.mixer_b.inputs[0] = -2000;
        let a = m.mixer_b.mix(m.tb, 0);
        m.mixer_b.inputs[0] = 2000;
        let b = m.mixer_b.mix(m.tb, 0);
        assert_ne!(a, b, "the second mixer's input cannot move it");
    }

    /// Every mixer the probe path mixes is handed the vector `feed` built — not only the one
    /// the round-6 fix wired.
    ///
    /// This is the audit that produced the fix, run as a test: start every auxiliary mixer's
    /// inputs on a value `feed` can never write, run one bit, and assert that the vector it
    /// mixed is the one it was given. `mixer_b` copies the whole array (`n` is the same, which
    /// is asserted too, because a different stride would make the copy and the sum disagree),
    /// and the second layer gets its own five inputs.
    #[test]
    fn every_mixer_on_the_probe_path_is_handed_the_vector_feed_built() {
        const POISON: i32 = 0x0BAD_0BAD;
        for exp2 in [0x1000u16, 0x1001, 0x1006, 0x1fff] {
            let mut p = CmParams::max();
            p.mem_bits = 16;
            p.exp2 = exp2;
            let mut m = CmModel::new(&p);
            m.new_byte(b"abcdefgh", 0);
            for k in 0..m.mixer_b.n {
                m.mixer_b.inputs[k] = POISON;
            }
            for k in 0..m.mixer2.n {
                m.mixer2.inputs[k] = POISON;
            }
            m.predict();
            if exp2 & 0x1000 != 0 {
                assert_eq!(
                    m.mixer_b.n, m.mixer.n,
                    "exp2 {exp2:#x}: the second mixer's stride is not the first one's"
                );
                let n = m.mixer_b.n;
                assert_eq!(
                    m.mixer_b.inputs[..n],
                    m.mixer.inputs[..n],
                    "exp2 {exp2:#x}: the second mixer mixed something `feed` did not build"
                );
            }
            if exp2 & 1 != 0 && m.model.has_match_sse() {
                assert!(
                    m.mixer2.inputs[..5].iter().any(|&v| v != POISON),
                    "exp2 {exp2:#x}: the second layer kept its poisoned inputs"
                );
            }
        }
    }

    /// The sample tournament is a minimum over candidates measured on one window, so a
    /// candidate that wins has to become the threshold the next one is compared against.
    ///
    /// The V16 arm set `choice` and left `best` at the pre-V16 figure, so the V21 check
    /// that followed accepted 950 against an incumbent of 900: the block was then coded
    /// with the candidate that had measured *larger* on the only window it was measured
    /// on. Pin the rule (and the tie, which keeps the earlier candidate) rather than one
    /// corpus's sample sizes.
    #[test]
    fn a_sample_winner_becomes_the_threshold() {
        assert_eq!(keep_smallest(1000, 6, 900, 16), (900, 16));
        assert_eq!(
            keep_smallest(900, 16, 950, 21),
            (900, 16),
            "950 must not displace an incumbent of 900"
        );
        assert_eq!(keep_smallest(900, 16, 800, 21), (800, 21));
        assert_eq!(
            keep_smallest(900, 16, 900, 21),
            (900, 16),
            "a tie keeps the first"
        );
    }

    /// A filtered body may only travel under a method byte that has a filter field.
    ///
    /// `method_for` maps V26/V28 onto the probe and indirect lanes regardless of the
    /// filter, and those headers have no room for a filter id: the encoder wrote one
    /// anyway, so the reader took the filter id for `exp` and the declaration for
    /// `exp2` and refused the block - a payload the writer produced and nothing could
    /// read. The refusal has to happen at the writer.
    #[test]
    fn a_filtered_body_refuses_a_model_with_no_filtered_method_byte() {
        let data = b"lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(40);
        let mut p = CmParams::max();
        p.model = Model::V28;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            encode_filtered_block(&data, &p, crate::filters::FILTER_DELTA2)
        }));
        assert!(
            r.is_err(),
            "the encoder wrote a filter id into a header that has no room for one"
        );
    }

    /// The probe byte's header is not `[method][mem][stream]`, so no shared writer may
    /// emit it.
    ///
    /// `method_for(V26, _)` is the probe byte, which is how `encode_block` and
    /// `encode_tuned_block` can reach `encode_body` with it: the reader then takes the
    /// memory figure for `exp`, the first stream bytes for `exp2`/`exp3` and the rest as
    /// the figure, and refuses the block. Both entry points are public, so the writer has
    /// to refuse instead of emitting a payload no reader parses.
    #[test]
    fn a_probe_only_model_is_not_written_by_the_short_header_encoder() {
        let data = b"lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(40);
        let mut p = CmParams::max();
        p.model = Model::V26;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| encode_block(&data, &p)));
        assert!(
            r.is_err(),
            "`encode_block` wrote the probe byte with a `[method][mem][stream]` header"
        );
    }

    /// Every method byte the decoder knows, handed a forged header: the table size, the
    /// record length and the probe's three switch words all come out of the payload, so a
    /// hostile one must be a refusal or a bounded decode - never a panic, and never more
    /// than `expected_len` bytes. `hostile_input_does_not_panic` covers one method (9);
    /// this walks the whole table so a lane that indexes a table from a payload field
    /// cannot regress unnoticed.
    #[test]
    fn every_method_byte_survives_a_forged_header() {
        let mut payload = Vec::new();
        for method in 0..=255u8 {
            for declared in [0u64, 1, 70_000, 1 << 20] {
                payload.clear();
                payload.push(method);
                payload.extend_from_slice(&[0x00, 0x00, 0x00]); // exp, exp2, exp3
                crate::varint::write_varint(&mut payload, declared);
                payload.extend_from_slice(&[0x55; 8]);
                let mut out = Vec::new();
                let _ = decode_block(&payload, &mut out, 512, &CmParams::max());
                assert!(
                    out.len() <= 512,
                    "method {method} declared {declared} emitted {} bytes",
                    out.len()
                );
                // The dictionary lanes parse two more fields before the figure.
                let mut dict_payload = payload.clone();
                dict_payload.splice(1..1, [1u8, 2]);
                let mut out = Vec::new();
                let _ = decode_block_with_dicts(
                    &dict_payload,
                    &mut out,
                    512,
                    &CmParams::max(),
                    &|_| Some(&b"0123456789abcdef"[..]),
                );
                assert!(out.len() <= 512, "method {method} (dict path) overran");
            }
        }
    }

    /// The blend divides twice per coded bit by a runtime divisor; the multiply-shift
    /// replacement has to agree with `idiv` on every value it can see, or the payload
    /// changes. The reachable domain is a weighted sum of 12-bit probabilities, i.e.
    /// at most 4095 * 16 with a divisor of 2..=16, so this is exhaustive over it.
    #[test]
    fn div_recip_matches_integer_division() {
        for d in 2..=16u32 {
            for x in 0..=(4095 * 16u32) {
                assert_eq!(div_recip(x, d), x / d, "div_recip({x}, {d})");
            }
            // The far corner of the domain the fast path accepts, plus values that
            // sit just below a multiple of d (where a rounding error would show).
            for x in [(1u32 << 24) - 1, (1u32 << 24) - 3, (1 << 24) - 16] {
                assert_eq!(div_recip(x, d), x / d, "corner {x}/{d}");
                let below = (x / d) * d;
                if below > 0 {
                    assert_eq!(div_recip(below - 1, d), (below - 1) / d, "below {d}");
                }
            }
        }
        // Outside the domain the divider is still right, including its two edges.
        assert_eq!(div_recip(7, 1), 7);
        assert_eq!(div_recip(7, 0), 0);
        assert_eq!(div_recip(1 << 24, 9), (1 << 24) / 9);
    }

    /// `bump`'s pair branch trains on the estimate `predict` recorded instead of
    /// recomputing the blend from the same slot, so pin both halves of that: the
    /// record is what `pair_mix` returned, and it is really read (changing it changes
    /// the weight update, which no recomputation would notice).
    #[test]
    fn pair_bump_trains_on_the_recorded_estimate() {
        let mut p = CmParams::max();
        p.mem_bits = 16;
        p.model = Model::V20;
        let (idx, g) = (900usize, 5usize);

        let mut a = CmModel::new(&p);
        let mut b = CmModel::new(&p);
        // A slot whose two counters disagree, so the weight update has a direction
        // to move in: p12 = 3400 with state 0 gives p_tab 696 against p_st 2048.
        let seeded = (3400u32 << 4) | 3;
        a.t_pair[idx] = seeded;
        b.t_pair[idx] = seeded;

        let pr = a.pair_mix(idx, g);
        assert!((1..P_MAX).contains(&pr), "pair_mix returned {pr}");
        assert_eq!(a.pred[g].get(), pr, "pair_mix did not record its estimate");
        let _ = b.pair_mix(idx, g);
        b.pred[g].set(4000);
        assert_ne!(a.pred[g].get(), b.pred[g].get());

        a.bump_pair(idx, 1, g);
        b.bump_pair(idx, 1, g);
        assert_ne!(
            a.w_isse[g * 2],
            b.w_isse[g * 2],
            "bump_pair ignored the recorded estimate"
        );
        // The rest of the slot still moved: the record only replaces the blend.
        assert_ne!(a.t_pair[idx], seeded, "pair slot untouched");
    }

    #[test]
    fn tables_are_sane() {
        let t = tables();
        let mut last = 0;
        for x in -2047..=2047 {
            let v = t.squash(x);
            assert!(v >= last, "squash must be monotone at {x}");
            last = v;
        }
        assert!(t.squash(-2047) < 60, "squash(-2047)={}", t.squash(-2047));
        assert!(t.squash(2047) > P_MAX - 60);
        assert!(
            (t.squash(0) as i32 - 2048).abs() <= 60,
            "squash(0)={}",
            t.squash(0)
        );
        assert!(
            t.stretch(2048).abs() <= 8,
            "stretch(0.5)={}",
            t.stretch(2048)
        );
        assert!(t.stretch(3000) > t.stretch(2048));
    }

    /// The count-pair models declare one byte per slot instead of two (V20: four,
    /// the merged pair slot), so the decoder has to derive the same table size from
    /// the payload it is given; a mismatch would either mis-size the table or trip
    /// the hostile-input clamp.
    /// A table above the decoder's ceiling must encode as the ceiling, not as the size
    /// asked for: the payload declares the memory and the decoder rebuilds the table from
    /// that declaration, so an unclamped model encoded into a payload the decoder then
    /// rebuilt smaller did not round-trip.
    ///
    /// Found by probing `kennedy.xls` at 2^28 with `cmprobe`, which reported MISMATCH;
    /// the record path (`encode_record_apm_with`) writes its own header and was the one
    /// that escaped, which is why the clamp lives where the model and the declaration are
    /// both derived rather than in the shared body.
    #[test]
    fn memory_above_the_ceiling_encodes_as_the_ceiling() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let data: Vec<u8> = (0..40_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let mut hi = CmParams::max();
        hi.mem_bits = 30;
        let mut lo = CmParams::max();
        lo.mem_bits = 27;
        let enc_hi = encode_wide_v6_apm_block(&data, &hi);
        let enc_lo = encode_wide_v6_apm_block(&data, &lo);
        assert_eq!(
            enc_hi, enc_lo,
            "above-ceiling tables must clamp, not diverge"
        );
        let mut out = Vec::new();
        decode_block(&enc_hi, &mut out, data.len(), &hi).expect("decode");
        assert_eq!(out, data, "and the payload must round-trip");
    }

    #[test]

    fn state_counter_models_roundtrip_and_declare_their_table() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| (i.wrapping_mul(37) % 7) as u8 + b'a')
            .collect();
        let mut mem = CmParams::max();
        mem.mem_bits = 18;
        for (name, enc) in [
            ("v17", encode_tuned_v17_state_block(&data, &mem) as Vec<u8>),
            ("v18", encode_wide_v18_state_block(&data, &mem)),
            ("v19", encode_record_v19_state_with(&data, &mem, 13)),
            ("v20", encode_tuned_v20_pair_block(&data, &mem)),
            ("v21", encode_record_v21_with(&data, &mem, 13)),
            ("v22", encode_wide_v22_state_block(&data, &mem)),
        ] {
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &mem)
                .unwrap_or_else(|e| panic!("{name} decode failed: {e}"));
            assert!(out == data, "{name} did not round-trip");
            // The payload must declare what the model actually allocates.
            let mut params = mem;
            params.model = match name {
                "v17" => Model::V17,
                "v18" => Model::V18,
                "v19" => Model::V19,
                "v21" => Model::V21,
                "v22" => Model::V22,
                _ => Model::V20,
            };
            let declared = decoder_mem_bytes(&params);
            assert_eq!(
                mem_bits_from_declared(
                    declared,
                    params.model,
                    params.big_match,
                    extra_table_bytes(params.exp4, params.x86b_kind)
                ),
                mem.mem_bits,
                "{name} memory figure does not decode to its table size"
            );
        }
    }

    /// The reader bounds decode concurrency with [`declared_memory`], so the peek has
    /// to agree with what `decoder_mem_bytes` wrote into the payload - and a payload
    /// it cannot parse must report the ceiling, never zero.
    /// A 1.0 build wrote every CM block with `CmParams::max()` and read it back with
    /// the same value; the payload does not carry the rates. The container's default is
    /// now `wide()` (rate 5, mixer_lr 10), so a method that fell through to the caller's
    /// parameters decoded to the right number of wrong bytes and returned `Ok` - a
    /// silent misdecode of every 1.0 archive. The payload's method byte has to own its
    /// parameters, which is what this asserts: decoding must not depend on the
    /// `CmParams` the caller happens to pass.
    /// The probe method carries its own switch words, and two of them used to
    /// disagree about whether the probability table exists: `exp` bit 5 asks for the
    /// ISSE mix (which reads `t`) while `exp2` bit 10 empties `t`. Nine bytes of
    /// payload panicked the decoder on its first predicted bit.
    #[test]
    fn a_probe_payload_that_asks_for_an_is_se_mix_over_an_empty_table_is_refused() {
        let payload = [METHOD_CM_EXPERIMENT, 48, 0x40, 0x08, 16, 0, 0, 0, 0, 0];
        let mut out = Vec::new();
        let res = decode_block(&payload, &mut out, 16, &CmParams::wide());
        assert!(
            res.is_err() || out.len() == 16,
            "a hostile probe payload must be refused or decoded, never a panic"
        );
    }

    /// A CM body cut short used to decode to `expected_len` bytes of garbage and
    /// return `Ok`, because the range decoder's `exhausted` could never be true.
    #[test]
    fn a_truncated_range_coded_body_is_refused() {
        let text: Vec<u8> = (0..20_000u32)
            .map(|i| b"the quick brown fox jumps over the lazy dog "[i as usize % 44])
            .collect();
        let payload = encode_block(&text, &CmParams::max());
        assert!(payload.len() > 100);
        let short = &payload[..payload.len() - 40];
        let mut out = Vec::new();
        let res = decode_block(short, &mut out, text.len(), &CmParams::max());
        assert!(res.is_err(), "a truncated body must be refused: {res:?}");
        assert!(
            out.is_empty(),
            "a refused block must not leave bytes behind"
        );
    }

    #[test]
    fn a_legacy_payload_decodes_the_same_whatever_the_caller_passes() {
        let text: Vec<u8> = (0..6000u32)
            .map(|i| b"the quick brown fox jumps over the lazy dog "[i as usize % 44])
            .collect();
        // Every parameter set whose method byte is a legacy one (no pinned rates).
        for p in [
            CmParams::max(),
            CmParams::wide(),
            CmParams::tuned(),
            CmParams::slow(),
        ] {
            let payload = encode_block(&text, &p);
            for caller in [CmParams::max()] {
                let mut out = Vec::new();
                decode_block(&payload, &mut out, text.len(), &caller)
                    .unwrap_or_else(|e| panic!("method {} decode: {e}", payload[0]));
                assert_eq!(
                    out, text,
                    "method {} decoded with the caller's parameters, not its own",
                    payload[0]
                );
            }
        }
    }

    /// The figure the reader divides its budget by must be what `CmModel::new` allocates,
    /// not what the payload says it used. The pair lanes were the hole: `t_pair` is a
    /// `u32` per slot while `decoder_mem_bytes` prices the table from the *model's*
    /// 2-byte slot, so `ultra` declared 396 MiB and allocated 640.
    #[test]
    fn declared_memory_is_the_model_it_builds() {
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let mut mem = CmParams::max();
        mem.mem_bits = 18;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("v11", encode_tuned_v11_apm_block(&data, &mem)),
            ("v20 pair", encode_tuned_v20_pair_block(&data, &mem)),
            (
                "v24 state pair",
                encode_tuned_v24_state_pair_block(&data, &mem),
            ),
            (
                "second layer",
                encode_second_layer_block(&data, &mem, false),
            ),
            ("line ind", encode_line_ind_block(&data, &mem)),
            ("pair layer", encode_pair_layer_block(&data, &mem)),
            ("wide", encode_wide_best(&data, &mem, true, true)),
            // Method 91 allocates a table of its own (`t_long`) on top of the counter
            // table, so it is the case that would catch a term priced on one side only.
            (
                "line col wide long",
                encode_line_col_mm_wide_long_block(&data, &mem),
            ),
            // ... and method 92 is the same lane plus a 49 KiB APM, which is inside the
            // `MIXER_BYTES_MAX` ceiling `model_bytes` charges every stage of that family
            // against: the figure must not move between the two ids.
            (
                "line col wide long agree",
                encode_line_col_mm_wide_long_agree_block(&data, &mem),
            ),
        ];
        for (name, payload) in cases {
            let method = payload[0];
            let mut hpos = 1usize;
            if matches!(method, METHOD_CM_DICT | METHOD_CM_DICT_PAIR) {
                crate::varint::read_varint(&payload, &mut hpos).unwrap();
                crate::varint::read_varint(&payload, &mut hpos).unwrap();
            }
            let declared = crate::varint::read_varint(&payload, &mut hpos).unwrap();
            let p = payload_params(method, declared).expect(name);
            let model = CmModel::new(&p);
            let real = model.bytes_allocated();
            let priced = declared_memory(&payload);
            assert!(
                priced >= real,
                "{name}: priced {priced} but allocates {real}"
            );
            // The figure the reader divides its budget by is `max(allocation, what the
            // payload declares)`. That is not the same as the allocation: the writer's
            // match-table term reserves 2^20 slots whatever `match_bits_for` builds
            // (`mem_bits_from_declared`, cm.rs:1543-1544), so at a 2^18 table v11 declares
            // 8_978_432 B and allocates 1_065_216 B. Pricing the allocation down to the
            // truth there would hand the reader 8.4x the concurrent blocks the writer
            // reserved - the over-commit this path exists to stop - so the declaration
            // wins whenever it is the larger of the two. What must hold is that the price
            // is never below either figure, and never above both plus the mixer slack.
            assert!(
                priced >= declared,
                "{name}: priced {priced} under its own declaration {declared}"
            );
            assert!(
                priced <= real.max(declared) + MIXER_BYTES_MAX + (1 << 20),
                "{name}: priced {priced}, allocates {real}, declares {declared} - over-charging starves the pool"
            );
        }
        // Pin the over-declaration itself, so a future encoder fix that makes the two
        // agree cannot pass silently as a read-side change: at 2^18 the reservation is
        // 8.4x the allocation and the read side must follow the reservation.
        let v11 = encode_tuned_v11_apm_block(&data, &mem);
        let declared = crate::varint::read_varint(&v11, &mut 1usize).unwrap();
        let real = CmModel::new(&payload_params(v11[0], declared).unwrap()).bytes_allocated();
        assert!(
            declared > real + (6 << 20),
            "2^18 v11 declares {declared}, allocates {real}"
        );
        assert_eq!(declared_memory(&v11), declared);
        // And the pair lane really is the wider slot: its table alone is 4 B/slot.
        let pair = encode_tuned_v24_state_pair_block(&data, &mem);
        let mut hpos = 1usize;
        let declared = crate::varint::read_varint(&pair, &mut hpos).unwrap();
        let p = payload_params(pair[0], declared).unwrap();
        let model = CmModel::new(&p);
        assert!(model.t_pair.len() * 4 >= (1 << 18) * 4);
        assert!(model.t.is_empty() && model.t_state.is_empty());
    }

    #[test]
    fn declared_memory_matches_what_the_encoder_writes() {
        let data: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
        for mem_bits in [18u32, 26, 27] {
            let mut mem = CmParams::max();
            mem.mem_bits = mem_bits;
            for (name, enc) in [
                ("v11", encode_tuned_v11_apm_block(&data, &mem)),
                ("v16", encode_record_v16_apm_with(&data, &mem, 17)),
                ("wide", encode_wide_best(&data, &mem, true, true)),
            ] {
                let declared = declared_memory(&enc);
                let mut params = mem;
                params.model = match name {
                    "v11" => Model::V11,
                    "v16" => Model::V16,
                    _ => Model::V16,
                };
                let expect = if name == "v16" {
                    // The record length sits ahead of the table size in these payloads.
                    declared
                } else {
                    decoder_mem_bytes(&params)
                };
                assert!(
                    declared <= u64::MAX / 2,
                    "{name}: unparseable payload must report the ceiling"
                );
                let bits = mem_bits_from_declared(expect, Model::V11, false, 0);
                assert!(
                    bits == mem_bits || name == "v16",
                    "{name} at 2^{mem_bits}: declared figure decodes to 2^{bits}"
                );
            }
        }
        assert_eq!(declared_memory(&[0u8]), u64::MAX);
        assert_eq!(declared_memory(&[]), u64::MAX);
    }

    #[test]
    fn slow_mixer_block_roundtrips_and_announces_itself() {
        // Method 12 fixes its own learning rate: the decoder must take it from
        // the method byte, whatever params the caller passes.
        let mut data = Vec::new();
        for i in 0..1200u32 {
            data.extend_from_slice(&(i.wrapping_mul(2_654_435_761)).to_le_bytes());
            data.extend_from_slice(b"|field|");
        }
        let enc = encode_slow_block(&data, &CmParams::max());
        assert_eq!(
            enc[0], METHOD_CM_SLOW_V2,
            "slow mixer must announce its method"
        );
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &CmParams::max()).expect("decode");
        assert_eq!(out, data);
        // A caller that asks for the tuned params still decodes it: the payload
        // wins over the caller's guess.
        let mut out2 = Vec::new();
        decode_block(&enc, &mut out2, data.len(), &CmParams::tuned()).expect("decode tuned");
        assert_eq!(out2, data);
    }

    #[test]
    fn v3_models_roundtrip_and_announce_their_methods() {
        // Model V3 adds order 5, which changes the mixer input count and the
        // counter updates: the method byte has to select it, not the caller.
        let mut data = Vec::new();
        for i in 0..700 {
            data.extend_from_slice(
                format!(
                    "row {i}: the quick brown fox jumps over the lazy dog, again and again
"
                )
                .as_bytes(),
            );
        }
        let mut v3 = CmParams::max();
        v3.model = Model::V3;
        let enc = encode_block(&data, &v3);
        assert_eq!(enc[0], METHOD_CM_V3, "V3 must announce its own method");
        for p in [CmParams::max(), CmParams::tuned(), v3] {
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p).expect("decode");
            assert_eq!(out, data, "V3 payload must decode with any caller params");
        }
        let enc_tuned = encode_tuned_block(&data, &v3);
        assert_eq!(enc_tuned[0], METHOD_CM_TUNED_V3);
        let mut out = Vec::new();
        decode_block(&enc_tuned, &mut out, data.len(), &CmParams::max()).expect("decode tuned v3");
        assert_eq!(out, data);
        let enc_filtered = encode_filtered_block(&data, &v3, crate::filters::FILTER_DELTA2);
        assert_eq!(enc_filtered[0], METHOD_CM_V3_FILTERED);
        let mut out = Vec::new();
        decode_block(&enc_filtered, &mut out, data.len(), &CmParams::max())
            .expect("decode filtered");
        assert_eq!(out, data);
    }

    #[test]
    fn v4_models_roundtrip_and_announce_their_methods() {
        // V4 adds a second match model and therefore a second hash table, which
        // changes the declared decoder memory: the decoder has to derive the same
        // counter-table size back from it.
        let mut data = Vec::new();
        for i in 0..600 {
            data.extend_from_slice(
                format!(
                    "record {i}: alpha=one beta=two gamma=three delta=four
"
                )
                .as_bytes(),
            );
        }
        let mut v4 = CmParams::max();
        v4.model = Model::V4;
        let enc = encode_block(&data, &v4);
        assert_eq!(enc[0], METHOD_CM_V4);
        for p in [CmParams::max(), CmParams::tuned(), CmParams::wide(), v4] {
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p).expect("decode");
            assert_eq!(out, data, "V4 payload must decode with any caller params");
        }
        let enc_tuned = encode_tuned_block(&data, &v4);
        assert_eq!(enc_tuned[0], METHOD_CM_TUNED_V4);
        let mut out = Vec::new();
        decode_block(&enc_tuned, &mut out, data.len(), &CmParams::max()).expect("decode tuned");
        assert_eq!(out, data);
        let enc_wide = encode_wide_block(&data, &v4);
        assert_eq!(enc_wide[0], METHOD_CM_WIDE_V4);
        let mut out = Vec::new();
        decode_block(&enc_wide, &mut out, data.len(), &CmParams::max()).expect("decode wide");
        assert_eq!(out, data);
        // The declared figure must account for the second match table.
        assert!(
            decoder_mem_bytes(&v4) > decoder_mem_bytes(&CmParams::max()) + (3 << 20) as u64,
            "V4 must declare the extra match table"
        );
    }

    #[test]
    fn v4_dictionary_blocks_roundtrip_and_help() {
        // The dictionary path primes the models with arbitrary bytes, so it has to
        // work with every model generation, not only the one the max lane uses.
        let dict: Vec<u8> = b"alpha=one beta=two gamma=three delta=four epsilon=five
"
        .iter()
        .cycle()
        .take(4096)
        .copied()
        .collect();
        let mut data = Vec::new();
        for i in 0..200 {
            data.extend_from_slice(
                format!(
                    "alpha=one beta=two gamma=three delta=four epsilon={i}
"
                )
                .as_bytes(),
            );
        }
        let mut v4 = CmParams::max();
        v4.model = Model::V4;
        let enc = encode_dict_block(&data, &v4, &dict, 7);
        assert_eq!(enc[0], METHOD_CM_DICT);
        let mut out = Vec::new();
        decode_block_with_dicts(&enc, &mut out, data.len(), &v4, &|id| {
            if id == 7 {
                Some(dict.as_slice())
            } else {
                None
            }
        })
        .expect("decode with dictionary");
        assert_eq!(out, data);
        // A missing dictionary is an error, never a wrong decode.
        let mut out2 = Vec::new();
        assert!(decode_block_with_dicts(&enc, &mut out2, data.len(), &v4, &|_| None).is_err());
        // And the dictionary must actually pay on data that echoes it.
        let plain = encode_block(&data, &v4);
        assert!(
            enc.len() < plain.len(),
            "dictionary block must beat no dictionary"
        );
    }

    #[test]
    fn blended_sse_methods_roundtrip_and_announce_itself() {
        // The blend the sweep found fixes rates *and* SSE weights, so it must be
        // implied by the method byte alone.
        let mut data = Vec::new();
        for i in 0..800 {
            data.extend_from_slice(
                format!(
                    "para {i}: the mixer averages four sources, three of them SSE.
"
                )
                .as_bytes(),
            );
        }
        let p = CmParams::max();
        for (enc, method) in [
            (
                encode_tuned_blend_block(&data, &p),
                METHOD_CM_TUNED_V4_BLEND,
            ),
            (encode_wide_blend_block(&data, &p), METHOD_CM_WIDE_V2_BLEND),
        ] {
            assert_eq!(enc[0], method, "method {method} must announce itself");
            for caller in [CmParams::max(), CmParams::tuned(), CmParams::wide(), p] {
                let mut out = Vec::new();
                decode_block(&enc, &mut out, data.len(), &caller).expect("decode");
                assert_eq!(
                    out, data,
                    "method {method} must decode with any caller params"
                );
            }
        }
        // The equal average and the blended tail disagree on real data, which is
        // the whole point: same model, different tail, different size.
        let mut v4 = CmParams::max();
        v4.model = Model::V4;
        let plain = encode_tuned_block(&data, &v4);
        let blended = encode_tuned_blend_block(&data, &p);
        assert_ne!(plain.len(), blended.len());
    }

    #[test]
    fn adaptive_counter_methods_roundtrip_and_beat_the_fixed_rate() {
        // Counters carrying a hit count change every prediction, so the method byte
        // has to imply the scheme; and the scheme has to actually be better, which
        // is the whole reason it exists.
        let mut data = Vec::new();
        for i in 0..1200 {
            data.extend_from_slice(
                format!(
                    "def f{i}(x):
    return x * {i} + 1  # adaptive counters
"
                )
                .as_bytes(),
            );
        }
        let p = CmParams::max();
        for (enc, method) in [
            (
                encode_tuned_adapt_block(&data, &p),
                METHOD_CM_TUNED_V4_ADAPT,
            ),
            (encode_wide_adapt_block(&data, &p), METHOD_CM_WIDE_V2_ADAPT),
        ] {
            assert_eq!(enc[0], method, "method {method} must announce itself");
            for caller in [CmParams::max(), CmParams::tuned(), CmParams::wide(), p] {
                let mut out = Vec::new();
                decode_block(&enc, &mut out, data.len(), &caller).expect("decode");
                assert_eq!(
                    out, data,
                    "method {method} must decode with any caller params"
                );
            }
        }
        let fixed = encode_tuned_blend_block(&data, &p);
        let adaptive = encode_tuned_adapt_block(&data, &p);
        assert!(
            adaptive.len() < fixed.len(),
            "adaptive counters must beat the fixed rate: {} vs {}",
            adaptive.len(),
            fixed.len()
        );
        // The counter word is still two bytes: 12-bit probability, 4-bit count.
        let mut m = CmModel::new(&adaptive_params(Model::V4, &p));
        m.new_byte(&data, 64);
        assert_eq!(m.t.len(), 1usize << p.mem_bits);
    }

    #[test]
    fn line_model_roundtrips_when_its_contexts_are_trained() {
        let mut data = Vec::new();
        for i in 0..1200u32 {
            data.extend_from_slice(
                format!(
                    "{i:05},alpha,beta,gamma,{}
",
                    i * 7 % 1000
                )
                .as_bytes(),
            );
        }
        let mut p = CmParams::max();
        p.mem_bits = 18;
        let enc = encode_line_v23_block(&data, &p);
        let mut dec = Vec::new();
        let dp = adaptive_params(Model::V23, &p);
        decode_block(&enc, &mut dec, data.len(), &dp).expect("decode");
        assert_eq!(dec.len(), data.len());
        if dec != data {
            let at = dec.iter().zip(&data).position(|(a, b)| a != b).unwrap();
            panic!("first difference at byte {at} of {}", data.len());
        }
    }

    #[test]
    fn selector_methods_roundtrip_from_the_method_byte() {
        // The five V25 lanes are their V20/V24 counterparts plus one switch, and each has to
        // reproduce its payload from the method byte alone - the switch travels there, not in
        // the header. The size assertions are the reason the switch exists: the sharper
        // selector is only worth five method bytes if it is ahead on this kind of data.
        let mut data = Vec::new();
        for i in 0..1200u32 {
            data.extend_from_slice(
                format!(
                    "{i:05},alpha,beta,gamma,{}
",
                    i * 7 % 1000
                )
                .as_bytes(),
            );
        }
        let mut p = CmParams::max();
        p.mem_bits = 18;
        // Only the lanes the chooser emits: the selector on the state-pair lane (with and
        // without the 2^24 match tables) and on the line model. Each has to reproduce its
        // payload from the method byte alone, because the switch travels there and not in
        // the header.
        let cases: [(u8, Vec<u8>); 3] = [
            (
                METHOD_CM_TUNED_V25_STATE_PAIR,
                encode_tuned_v25_state_pair_block(&data, &p),
            ),
            (
                METHOD_CM_TUNED_V25_PAIR_BM_STATE,
                encode_tuned_v25_state_pair_bm_block(&data, &p),
            ),
            (
                METHOD_CM_TUNED_V25_LINE,
                encode_tuned_v25_line_block(&data, &p),
            ),
        ];
        for (method, enc) in cases {
            assert_eq!(enc[0], method, "method byte travels in the payload");
            let mut dec = Vec::new();
            decode_block(&enc, &mut dec, data.len(), &CmParams::wide()).expect("decode");
            assert_eq!(dec, data, "method {method} did not round-trip");
        }
        // The switch has to change the model, or the five method bytes are dead weight: the
        // payloads of a lane and its selector variant differ on the same bytes. The size
        // evidence lives in the measurement log §2.61 - on a corpus, not on a fixture this small.
        assert_ne!(
            encode_tuned_v24_state_pair_block(&data, &p),
            encode_tuned_v25_state_pair_block(&data, &p)
        );
        assert_ne!(
            encode_line_v23_block(&data, &p),
            encode_tuned_v25_line_block(&data, &p)
        );
    }

    #[test]
    fn wide_block_roundtrips_and_announces_itself() {
        // Method 13 fixes both adaptation constants; the decoder must take them
        // from the method byte and ignore the caller's params.
        let mut data = Vec::new();
        for i in 0..1500u32 {
            data.extend_from_slice(&i.wrapping_mul(40_503).to_le_bytes());
            data.extend_from_slice(&[0, 0, 1]);
        }
        let enc = encode_wide_block(&data, &CmParams::max());
        assert_eq!(
            enc[0], METHOD_CM_WIDE_V2,
            "wide counters must announce their method"
        );
        for p in [CmParams::max(), CmParams::tuned(), CmParams::slow()] {
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p).expect("decode");
            assert_eq!(out, data, "method 13 must decode with any caller params");
        }
    }

    #[test]
    fn tuned_block_roundtrips_and_announces_itself() {
        // Method 8 must decode with the caller's default params: the rates come
        // from the method byte, not from the caller.
        let mut data = Vec::new();
        for i in 0..900 {
            data.extend_from_slice(
                format!(
                    "<item id=\"{i}\" kind=\"measurement\" unit=\"kelvin\"/>
"
                )
                .as_bytes(),
            );
        }
        // V2 sends METHOD_CM_TUNED_V2; a V1 params set keeps sending 8, so both
        // model generations stay decodable and neither is ambiguous.
        let enc = encode_tuned_block(&data, &CmParams::max());
        assert_eq!(
            enc[0], METHOD_CM_TUNED_V2,
            "tuned V2 must announce its method"
        );
        let mut v1 = CmParams::tuned();
        v1.model = Model::V1;
        let enc_v1 = encode_tuned_block(&data, &v1);
        assert_eq!(enc_v1[0], METHOD_CM_TUNED, "tuned V1 keeps its own method");
        let mut out_v1 = Vec::new();
        decode_block(&enc_v1, &mut out_v1, data.len(), &CmParams::max()).expect("decode v1");
        assert_eq!(out_v1, data, "V1 payload still decodes");
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &CmParams::max()).expect("decode");
        assert_eq!(out, data);
        // Same payload, decoded with a *different* memory setting: only mem_bits
        // travels in the header, so the rates must still be the tuned ones.
        let mut other = Vec::new();
        decode_block(&enc, &mut other, data.len(), &CmParams::small()).expect("decode");
        assert_eq!(other, data);
        // Tiny inputs fall back to stored blocks and still decode.
        let tiny = b"hi".to_vec();
        let enc = encode_tuned_block(&tiny, &CmParams::max());
        let mut out = Vec::new();
        decode_block(&enc, &mut out, tiny.len(), &CmParams::max()).expect("decode");
        assert_eq!(out, tiny);
        // Hostile headers: a truncated tuned payload must error, not panic.
        for cut in 1..enc.len().min(8) {
            let mut out = Vec::new();
            let _ = decode_block(&enc[..cut], &mut out, tiny.len(), &CmParams::max());
            assert!(out.len() <= tiny.len());
        }
    }

    #[test]
    fn roundtrip_text() {
        let data = b"the quick brown fox jumps over the lazy dog. ".repeat(200);
        let p = CmParams::small();
        let enc = encode_block(&data, &p);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len(), &p).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn roundtrip_tiny_and_binary() {
        let p = CmParams::small();
        for n in [0usize, 1, 31, 32, 33, 100] {
            let data: Vec<u8> = (0..n).map(|i| (i * 77 % 251) as u8).collect();
            let enc = encode_block(&data, &p);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len(), &p).unwrap();
            assert_eq!(out, data);
        }
        let mut rnd = Vec::new();
        let mut x = 7u32;
        for _ in 0..5000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            rnd.push((x >> 16) as u8);
        }
        let enc = encode_block(&rnd, &p);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, rnd.len(), &p).unwrap();
        assert_eq!(out, rnd);
    }

    #[test]
    fn deterministic_output() {
        let data = b"abcabcabcabcabcabcabcabcabcabc".repeat(50);
        let p = CmParams::small();
        assert_eq!(encode_block(&data, &p), encode_block(&data, &p));
    }

    #[test]
    fn beats_lz_on_natural_like_text() {
        // Pseudo-natural text: varied word order from a fixed vocabulary. Unlike
        // one repeated sentence (where a single LZ match is optimal and CM has
        // nothing to predict), this is the regime CM exists for.
        let words = [
            "the", "of", "and", "to", "in", "that", "is", "was", "for", "with", "as", "his", "on",
            "be", "at", "by", "had", "not", "are", "but", "from", "or", "have", "an", "they",
            "which", "one", "you", "were", "her", "all", "she", "there", "would", "their", "we",
            "him", "been", "has", "when", "who", "will", "more", "no", "if", "out", "so", "said",
            "what", "up", "its", "about", "into", "than", "them",
        ];
        let mut text = Vec::new();
        let mut x: u64 = 0x243F_6A88_85A3_08D3;
        for i in 0..6000usize {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let w = words[(x as usize) % words.len()];
            text.extend_from_slice(w.as_bytes());
            text.push(if i % 11 == 10 { 10u8 } else { b' ' });
        }
        let p = CmParams::small();
        let cm = encode_block(&text, &p).len();
        let lz = crate::lz::encode_block(&text, &crate::lz::LzParams::balanced()).len();
        assert!(cm < lz, "cm {cm} should beat lz {lz} on natural-like text");
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let data = b"lorem ipsum dolor sit amet ".repeat(40);
        let p = CmParams {
            adaptive: false,
            sse_weights: [1, 1, 1, 1],
            match_conf: 56,
            apm_rate: 6,
            mem_bits: 14,
            rate: 4,
            mixer_lr: 14,
            lr_warm1: 4,
            lr_warm2: 16,
            lr_cool: 96,
            lr_warm_step: 2,
            model: Model::V2,
            record: 0,
            sharp_apm: false,
            exp: 0,
            exp2: 0,
            exp3: 0,
            exp4: 0,
            x86b_kind: X86B_SHIPPED,
            mix_gain: 0,
            big_match: false,
            json_val: false,
        };
        let enc = encode_block(&data, &p);
        for cut in [0usize, 1, 2, enc.len() / 2, enc.len() - 1] {
            let mut out = Vec::new();
            let res = decode_block(&enc[..cut], &mut out, data.len(), &p);
            assert!(res.is_err() || out.len() == data.len());
        }
        for seed in 0..8u32 {
            let mut c = enc.clone();
            let idx = (seed as usize * 13) % c.len();
            c[idx] ^= 0x33;
            let mut out = Vec::new();
            let _ = decode_block(&c, &mut out, data.len(), &p);
            assert!(out.len() <= data.len());
        }
    }
}

#[cfg(test)]
mod dict_tests {
    use super::*;

    fn corpus() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..1200 {
            v.extend_from_slice(
                format!("<item id=\"{i}\" kind=\"measurement\" unit=\"kelvin\"/>\n").as_bytes(),
            );
        }
        v
    }

    /// The index `predict` stores must be the index `update` would have recomputed, at
    /// every bit of a real stream. If the two ever disagree the model bumps a slot it did
    /// not read, which is a different payload - so this pins the invariant itself, not
    /// just its effect on a round trip.
    #[test]
    fn probe_cache_matches_the_recomputed_index() {
        for model in [Model::V11, Model::V20, Model::V23] {
            let mut p = CmParams::max();
            p.mem_bits = 16;
            p.model = model;
            p.adaptive = true;
            let mut m = CmModel::new(&p);
            let data: Vec<u8> = (0..1024u32)
                .map(|i| ((i * 37 + i / 7) % 251) as u8)
                .collect();
            for pos in 0..data.len() {
                m.new_byte(&data, pos);
                for j in (0..8).rev() {
                    let bit = ((data[pos] >> j) & 1) as u32;
                    let _ = m.predict();
                    // `predict` reads `c0` and `update` shifts it only at its end, so the
                    // hash inputs are the same on both sides of the call.
                    let c0 = m.c0;
                    let nord = m.model.orders().len();
                    for i in 0..nord {
                        let want = ((m.h[i] ^ c0.wrapping_mul(0x9E37_79B1)) as usize) & m.mask;
                        assert_eq!(m.probe_idx[i], want, "{model:?} order {i}");
                    }
                    let words = [m.word_hash, m.word_pair];
                    for k in 0..NWORD {
                        let want = ((words[k] ^ c0.wrapping_mul(0x85EB_CA6B)) as usize) & m.mask;
                        assert_eq!(m.probe_idx[nord + k], want, "{model:?} word {k}");
                    }
                    let want0 = (c0.wrapping_mul(0x2545_F491) as usize) & m.mask;
                    assert_eq!(m.probe_idx[nord + 2], want0, "{model:?} order-0");
                    if m.model.has_sparse() {
                        let want = ((m.h_sparse ^ c0.wrapping_mul(0xC2B2_AE35)) as usize) & m.mask;
                        assert_eq!(m.probe_idx[nord + 3], want, "{model:?} sparse");
                    }
                    if m.model.has_stride() {
                        let w1 = (m.h_stride ^ c0.wrapping_mul(0x9E37_79B1)) as usize & m.mask;
                        let w2 = (m.h_skip ^ c0.wrapping_mul(0x85EB_CA6B)) as usize & m.mask;
                        assert_eq!(m.probe_idx[nord + 4], w1, "{model:?} stride");
                        assert_eq!(m.probe_idx[nord + 5], w2, "{model:?} skip");
                    }
                    m.update(bit);
                }
            }
        }
    }

    /// Why the counter *value* is not carried across the same boundary, only its index:
    /// the twelve contexts share one table, so two of them can land on the same slot in
    /// the same bit. `update` bumps the groups in order, which means a later group must
    /// observe a slot an earlier group has just written - the second load is not
    /// redundant, and caching the value would change the prediction on every alias. This
    /// test fails if the table stops aliasing (or the arithmetic changes), which is the
    /// signal that the reload could be reconsidered.
    #[test]
    fn context_indices_alias_so_the_slot_reload_stays() {
        let mut p = CmParams::max();
        p.mem_bits = 16;
        p.model = Model::V20;
        p.adaptive = true;
        let p = p.clamped();
        let mut m = CmModel::new(&p);
        let data: Vec<u8> = (0..2048u32)
            .map(|i| ((i * 91 + i / 13) % 251) as u8)
            .collect();
        let mut aliases = 0usize;
        let mut bits = 0usize;
        for pos in 0..data.len() {
            m.new_byte(&data, pos);
            for j in (0..8).rev() {
                let bit = ((data[pos] >> j) & 1) as u32;
                let _ = m.predict();
                let nord = m.model.orders().len();
                // Every group the cache covers, in the order `update` bumps them.
                let mut groups: Vec<usize> = (0..nord + NWORD).collect();
                groups.push(nord + 2);
                if m.model.has_sparse() {
                    groups.push(nord + 3);
                }
                if m.model.has_stride() {
                    groups.push(nord + 4);
                    groups.push(nord + 5);
                }
                let mut seen: Vec<usize> = Vec::with_capacity(groups.len());
                for g in groups {
                    let idx = m.probe_idx[g];
                    if seen.contains(&idx) {
                        aliases += 1;
                    }
                    seen.push(idx);
                }
                bits += 1;
                m.update(bit);
            }
        }
        assert!(
            aliases > 0,
            "no aliasing in {bits} bits: the reload of t_pair could then be cached"
        );
    }

    #[test]
    fn primed_block_roundtrips_and_beats_unprimed() {
        let dict = corpus();
        let block = &dict[5000..5000 + 2048];
        let p = CmParams::max();
        let with = encode_dict_block(block, &p, &dict, 2);
        let without = encode_block(block, &p);
        assert_eq!(with[0], METHOD_CM_DICT);
        assert!(
            with.len() < without.len(),
            "primed payload {} should beat unprimed {}",
            with.len(),
            without.len()
        );
        let mut out = Vec::new();
        decode_block_with_dicts(&with, &mut out, block.len(), &p, &|id| {
            if id == 2 {
                Some(&dict[..])
            } else {
                None
            }
        })
        .expect("decode");
        assert_eq!(out, block);
    }

    #[test]
    fn detect_record_finds_the_fundamental_and_ignores_noise() {
        // A 13-byte record whose last two bytes are a counter: every position
        // repeats 13 back except the counter, so the detector must report 13 and
        // not its multiples 26/39.
        let mut buf = Vec::new();
        for i in 0..4000u32 {
            let mut rec = [0u8; 13];
            rec[0..5].copy_from_slice(b"RECRD");
            rec[5..9].copy_from_slice(&i.to_le_bytes());
            rec[9] = b'|';
            rec[10] = b'|';
            rec[11] = b'|';
            rec[12] = b'\n';
            buf.extend_from_slice(&rec);
        }
        assert_eq!(detect_record(&buf, 96 << 10), 13);

        // Random bytes have no record structure and must report 0, not a lucky
        // offset.
        let mut seed = 0x1234_5678u32;
        let noise: Vec<u8> = (0..60000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                (seed >> 24) as u8
            })
            .collect();
        assert_eq!(
            detect_record(&noise, 96 << 10),
            0,
            "noise reported a record"
        );
    }

    #[test]
    fn record_model_round_trips_and_carries_its_length() {
        // Row-structured data with a real period: this is the shape the record
        // model exists for (`kennedy.xls` is 13, `ptt5` is 216).
        let mut buf = Vec::new();
        for row in 0..3000u32 {
            buf.extend_from_slice(b"row=");
            buf.extend_from_slice(&(row % 97).to_le_bytes());
            buf.extend_from_slice(b";flag=");
            buf.push(b'A' + (row % 13) as u8);
            buf.extend_from_slice(b";pad=xxxxxxxxx\n");
        }
        let p = CmParams::max();
        let enc = encode_record_block(&buf, &p);
        assert_eq!(enc[0], METHOD_CM_RECORD_V10);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, buf.len(), &p).unwrap();
        assert!(out == buf, "record model round trip differs");

        // The length travels in the payload, so the decoder has to bound it: a
        // hand-built payload with an out-of-range stride is rejected instead of
        // indexing off the end of the history.
        let mut bad = vec![METHOD_CM_RECORD_V10];
        crate::varint::write_varint(&mut bad, decoder_mem_bytes(&p));
        crate::varint::write_varint(&mut bad, 1000);
        bad.extend_from_slice(&[0u8; 16]);
        let mut o = Vec::new();
        assert!(
            decode_block(&bad, &mut o, 64, &p).is_err(),
            "an out-of-range record length must be rejected"
        );
    }

    #[test]
    fn primed_decode_is_deterministic_and_rejects_a_missing_dictionary() {
        let dict = corpus();
        let block = &dict[100..100 + 1024];
        let p = CmParams::max();
        let enc = encode_dict_block(block, &p, &dict, 7);
        let mut a = Vec::new();
        let mut b = Vec::new();
        decode_block_with_dicts(&enc, &mut a, block.len(), &p, &|_| Some(&dict[..])).unwrap();
        decode_block_with_dicts(&enc, &mut b, block.len(), &p, &|_| Some(&dict[..])).unwrap();
        assert_eq!(a, b, "primed decode must be bit-identical across runs");
        let mut c = Vec::new();
        assert!(decode_block_with_dicts(&enc, &mut c, block.len(), &p, &|_| None).is_err());
    }
}

#[cfg(test)]
mod pinned_method_bytes {
    //! Every frozen CM method byte, pinned by its payload and by its decoded bytes.
    //!
    //! Why this module exists: every other CM test in this tree encodes and decodes
    //! inside one build, so it proves that the two halves of *this* build agree with
    //! each other. None of them proves that the bytes an archive already holds still
    //! decode to the bytes it was written from. A one-line change to [`Tables`],
    //! `TabRead`, `bump_tab`, `Apm::update` or `Mixer::update` moves a probability,
    //! a counter step or a table entry, and both halves of every such test move
    //! together: the suite stays green while every archive written by an earlier
    //! build decodes into different bytes. `the format definition` §5.1.3 promises the opposite
    //! ("reusing an id for a changed model would decode an old archive into
    //! different bytes"), and the method-14 shift collision is the same failure
    //! class arriving through the shift rather than through the model.
    //!
    //! The pins are xxh64 digests rather than byte dumps: 68 payloads would be
    //! ~60 KiB of fixture that nobody can review. Each row is
    //! `(method, payload_len, payload_xxh64)`. The *decoded* output is pinned per input
    //! shape rather than per method, in [`DECODED_XXH64`] and [`TS_DECODED_XXH64`],
    //! because the method byte decides how the bytes are coded and never what they are,
    //! while the *input* is a fixture choice: one fixed-schema table for every lane, and
    //! a stamped log for the one lane (79) whose transform declines anything else.
    //!
    //! [`fixture`], [`DICT`] and the parameters below are part of the pin: changing
    //! any of them changes every payload digest, and that is the point. If a change
    //! to the *format* is intended, the SPEC's table and every other reader of it
    //! move with it and these digests are re-measured; if only the digests moved,
    //! the change altered how an existing archive decodes and the code is what has
    //! to be reverted.

    use super::*;

    /// Counter-table size the pins were taken at. Small (256 KiB of counters) so
    /// the module can build 56 models quickly; the counter tables, the stretch/
    /// squash tables, the mixer weights and the APM buckets are whatever they are
    /// at any size, so a change to any of them moves these digests at any size.
    const MEM_BITS: u32 = 18;

    /// Record length the record lanes (33/35/43/45/48/51) declare. Any value is
    /// legal in the payload; a fixed one is what makes the pin reproducible.
    const RECORD: usize = 13;

    /// Id the two primed lanes (7, 56) name for their dictionary.
    const DICT_ID: u32 = 0x0d1c_7001;

    /// The dictionary the primed lanes are coded against. Literal bytes: the pin
    /// must not depend on anything outside this file.
    const DICT: &[u8] = b"cat dictionary lane: the model is run over the tail of \
the predecessor block without coding one bit of it, so a block that shares a schema \
with the block before it starts from a trained model instead of a cold one. This \
sentence exists only to be primed over, and it is deliberately long enough that the \
primed tables are warm before the first coded byte. Columns: id,name,value,flag.\n";

    /// The single input every method is pinned against: a fixed-schema table, because
    /// the column lane (71) declines anything else and the record lanes want a block
    /// whose record length is plausible.
    fn fixture() -> Vec<u8> {
        let mut out = String::from("id,name,value,flag\n");
        for i in 0..40u32 {
            out.push_str(&format!(
                "{i},{},{},{}\n",
                ["alpha", "beta", "gamma", "delta"][(i % 4) as usize],
                (i * 37) % 997,
                if i % 3 == 0 { 'y' } else { 'n' }
            ));
        }
        out.into_bytes()
    }

    /// The input method 79 is pinned against: a stamped log, because that lane's
    /// transform declines anything else and a payload it declined is a *stored* payload,
    /// which pins nothing about the model.
    ///
    /// It is the same shape the transform exists for - one canonical 24-byte timestamp at
    /// the head of every line, monotone - at 48 lines, and its text is built by
    /// [`crate::logts::text`], so a change to the canonical spelling moves this fixture
    /// and every digest below it. That is the pin working, not a hole in it.
    fn log_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        let mut ms = 1_730_000_000_206u64;
        for i in 0..48u32 {
            out.extend_from_slice(&crate::logts::text(ms));
            out.extend_from_slice(
                format!(
                    " INFO [api-gateway] request completed status={} duration_ms={} bytes={}
",
                    200 + i % 5,
                    1_000 + (i * 37) % 997,
                    (i * 13) % 4_096
                )
                .as_bytes(),
            );
            ms += 3 + (i as u64 * 7) % 900;
        }
        out
    }

    /// The input method 87 is pinned against: a delimited table whose second column is
    /// a date, at one byte offset on every line, monotone, behind a header row.
    ///
    /// It is the shape the transform exists for and nothing else: the fixture above has
    /// no date, and `log_fixture`'s date is at the head of the line, which 87 declines by
    /// construction because that is method 79's shape. Its text is built by
    /// [`crate::recdate::text`], so a change to the canonical spelling moves this fixture
    /// and the digest below it - the pin working, not a hole in it.
    fn date_fixture() -> Vec<u8> {
        let mut out = b"id,timestamp,name
"
        .to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..48u32 {
            out.extend_from_slice(
                format!(
                    "{},{},{}",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii"),
                    ["alpha", "beta", "gamma"][(i % 3) as usize]
                )
                .as_bytes(),
            );
            out.push(b'\n');
            secs += 3 + (i as u64 * 7) % 900;
        }
        out
    }

    /// The input method 96 is pinned against: JSON Lines, one record a line, with the names
    /// in a fixed order and the CRLF the corpus has. A block that is not JSON declines, and a
    /// *stored* payload pins nothing about the lane.
    fn json_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..48u32 {
            out.extend_from_slice(
                format!(
                    "{{\"id\":{},\"uuid\":\"1de9ea66-01ea-1734-e935-{:012x}\",\"user\":{{\"first\":\"{}\",\"last\":\"Chen\",\"email_domain\":\"example.com\"}},\"city\":\"{}\",\"status\":\"closed\",\"tags\":[\"b2c\"],\"amount_cents\":{},\"currency\":\"EUR\",\"created_at\":\"2024-10-27T03:46:37Z\",\"score\":{}.{},\"active\":{},\"notes\":\"order processed by worker-{} via queue-C\"}}

",
                    128_883 + i,
                    i as u64,
                    ["Maria", "Ivan", "Sofia", "Kai", "Elena"][(i % 5) as usize],
                    ["Riga", "Lyon", "Perth", "Osaka", "Berlin"][(i % 5) as usize],
                    32_410 + i,
                    10 + (i * 7) % 89,
                    (i * 37) % 1_000,
                    if i % 3 == 0 { "false" } else { "true" },
                    (i * 11) % 40,
                )
                .as_bytes(),
            );
        }
        out
    }

    /// The input method `method` is pinned against. One shape per transform: the
    /// fixture above is a fixed-schema table (the column and record lanes need one),
    /// `log_fixture` is a stamped log (the timestamp lane needs one), `date_fixture`
    /// is a dated table (the record-date lane needs one) and `json_fixture` is JSON Lines
    /// (the name-id lane needs one).
    fn input_for(method: u8) -> Vec<u8> {
        match method {
            METHOD_CM_LINE_TS | METHOD_CM_LINE_TS_LANE | METHOD_CM_LINE_TS_TPL => log_fixture(),
            // The two dated-table lanes want a dated table: 87's transform and 95's both
            // decline a block without one, and a *stored* payload pins nothing.
            METHOD_CM_LINE_COL_TS | METHOD_CM_COL_TS => date_fixture(),
            METHOD_CM_JSON_KEYS => json_fixture(),
            _ => fixture(),
        }
    }

    /// The four method bytes that carry `[filter][uvar mem][stream]`.
    fn is_filtered(method: u8) -> bool {
        matches!(
            method,
            METHOD_CM_FILTERED
                | METHOD_CM_V2_FILTERED
                | METHOD_CM_V3_FILTERED
                | METHOD_CM_V4_FILTERED
        )
    }

    /// The six method bytes that carry `[uvar mem][uvar record][stream]`.
    fn is_record(method: u8) -> bool {
        matches!(
            method,
            METHOD_CM_RECORD_V10
                | METHOD_CM_RECORD_V10_APM
                | METHOD_CM_RECORD_V14_APM
                | METHOD_CM_RECORD_V16_APM
                | METHOD_CM_RECORD_V19_STATE
                | METHOD_CM_DEEP_RECORD_V21
        )
    }

    /// The two method bytes whose body is primed with a dictionary.
    fn is_dictionary(method: u8) -> bool {
        matches!(method, METHOD_CM_DICT | METHOD_CM_DICT_PAIR)
    }

    /// The parameter record the method byte *is*: `params_for_method`, the model the
    /// byte names, the switches the byte implies and the table size it declares -
    /// i.e. exactly what `decode_inner` derives, with nothing taken from a caller.
    fn params(method: u8) -> CmParams {
        let mut p = encoder_params(method, MEM_BITS);
        if let Some((exp, exp2)) = method_switches(method) {
            p.exp = exp;
            p.exp2 = exp2;
        }
        if method_big_match(method) {
            p.big_match = true;
        }
        p.exp3 = method_exp3(method);
        // The fourth word too: method 91's dedicated table is part of the figure its
        // payload declares, and this helper is the header's second, independent copy.
        p.exp4 = method_exp4(method);
        if is_record(method) {
            p.record = RECORD;
        }
        p.clamped()
    }

    /// Build the payload `method` names around [`fixture`].
    ///
    /// Every field is written here from [`params`], `decoder_mem_bytes` and the
    /// method byte alone, so this header is a second, independent copy of the one
    /// `decode_inner` reads. A drift between the two is a failed decode, not a
    /// silently different payload.
    /// A dated, delimited table of the shape an earlier benchmark has: a header row
    /// with no date, then one ISO-8601 timestamp per line at a fixed offset, monotone,
    /// with deltas under a thousand seconds.
    fn dated_table(lines: usize) -> Vec<u8> {
        let mut out = b"id,timestamp,name
"
        .to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..lines {
            let text = String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii");
            out.extend_from_slice(
                format!(
                    "{},{text},alpha
",
                    100_000 + i
                )
                .as_bytes(),
            );
            secs += 3 + (i as u64 * 7) % 900;
        }
        out
    }

    /// Every line-column lane has to invert through the parameter set the **container**
    /// builds, not through the one the caller happens to hold.
    ///
    /// `codec::decode` hands `cm::CmParams::wide()` in, and `decode_inner` takes the
    /// fields no method byte names from it - `sharp_apm` among them. Method 87's builder
    /// set `sharp_apm = true` while `params_for_method` did not list the id as one of the
    /// sharpened-selector lanes, so the reader rebuilt the model with the plain first APM:
    /// every `csv` archive this tree wrote (508,529 B at `ultra`) failed with "compressed
    /// stream truncated", and nothing caught it - packing, `list`, `info` and the frozen
    /// pin table all passed, because the pin decodes with a parameter set it built itself
    /// and a 48-line fixture is small enough for the two models to agree on every bit.
    #[test]
    fn every_line_col_lane_inverts_through_the_containers_parameter_set() {
        let data = dated_table(4_000);
        let mut mem = CmParams::max();
        mem.mem_bits = 20;
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("82 line col", encode_line_col_block(&data, &mem)),
            ("83 line col mm", encode_line_col_mm_block(&data, &mem)),
            (
                "84 line col wide",
                encode_line_col_mm_wide_block(&data, &mem),
            ),
            ("87 record date", encode_line_col_ts_block(&data, &mem)),
            (
                "95 columnar dated table",
                encode_column_ts_block(&data, &mem),
            ),
            (
                "88 line col per-context rate",
                encode_line_col_mm_wide_lr_block(&data, &mem),
            ),
            ("89 layer bucket", encode_line_col_layer_block(&data, &mem)),
        ];
        for (name, payload) in cases {
            let mut out = Vec::new();
            decode_block_with_dicts(&payload, &mut out, data.len(), &CmParams::wide(), &|_| None)
                .unwrap_or_else(|e| {
                    panic!(
                        "{name} (method {}) must decode through the container's base: {e}",
                        payload[0]
                    )
                });
            assert_eq!(out, data, "{name}: decoded bytes");
        }
        // And the specific mechanism, so a future encoder that stops sharpening this lane
        // has to move the table with it instead of silently disagreeing again.
        let lane = payload_params(
            METHOD_CM_LINE_COL_TS,
            decoder_mem_bytes(&{
                let mut q = adaptive_params(Model::V29, &mem);
                q.sharp_apm = true;
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_EXP2;
                q.clamped()
            }),
        )
        .expect("method 87 names a parameter record");
        assert!(
            lane.sharp_apm,
            "method 87 must be a sharpened-selector lane"
        );
    }

    /// Method 96 has to invert through the parameter set the **container** builds too: its
    /// builder sets `sharp_apm`, the selector word, the two continuing-match bits and the
    /// fourth word, and `decode_inner` derives all four from the byte. Method 87 shipped
    /// without the last of those and every `csv` archive failed with "compressed stream
    /// truncated"; this is the same check for the same class of mistake.
    #[test]
    fn the_json_lane_inverts_through_the_containers_parameter_set() {
        let json = json_fixture();
        let mut mem = CmParams::max();
        mem.mem_bits = 20;
        let payload = encode_json_keys_block(&json, &mem);
        assert_eq!(
            payload[0], METHOD_CM_JSON_KEYS,
            "the gate must take this fixture"
        );
        let mut out = Vec::new();
        decode_block_with_dicts(&payload, &mut out, json.len(), &CmParams::wide(), &|_| None)
            .expect("method 96 must decode through the container's base");
        assert_eq!(out, json, "the json lane through the container's base");
        // and the specific mechanism: the byte alone has to name the sharpened selector
        let lane = payload_params(
            METHOD_CM_JSON_KEYS,
            decoder_mem_bytes(&{
                let mut q = adaptive_params(Model::V29, &mem);
                q.sharp_apm = true;
                q.exp = SELECTOR_EXP;
                q.exp2 = LINE_COL_MM_WIDE_EXP2;
                q.exp3 = LINE_COL_MM_WIDE_EXP3;
                q.exp4 = LINE_COL_MM_WIDE_LONG_FINE_EXP4;
                q.clamped()
            }),
        )
        .expect("method 96 names a parameter record");
        assert!(
            lane.sharp_apm,
            "method 96 must be a sharpened-selector lane"
        );
        assert_eq!(
            lane.exp4, LINE_COL_MM_WIDE_LONG_FINE_EXP4,
            "94's fourth word"
        );
    }

    /// Method 98 is the only id whose payload may declare a 2^28 counter table, and the
    /// figure it declares has to be the memory the reader will allocate for it.
    ///
    /// Three things are asserted, and each of them is a way the id could be half-shipped:
    ///
    /// 1. a 98 payload at 2^28 round-trips through the *container's* base parameters, so
    ///    the lane decodes without the caller's `CmParams` agreeing with it;
    /// 2. its declared figure is `model_bytes` of what it allocates - the same number
    ///    `declared_memory` divides the reader's budget by, so a 2^28 block cannot be
    ///    admitted at the concurrency of a 2^27 one;
    /// 3. the same declared figure under any *other* id recovers 2^27, because their
    ///    ceiling did not move. That is what makes this an id and not a constant: a 1.10
    ///    reader refuses the block by name instead of rebuilding a table half the size.
    #[test]
    fn the_2p28_lane_is_the_one_the_reader_prices() {
        // 32 KiB is small enough that the model is cold for its whole length and large
        // enough that the encoder does not fall back to a stored payload.
        let data: Vec<u8> = (0..(32usize << 10))
            .map(|i| {
                (b"the counter table is the model, one slot at a time"[i % 46])
                    .wrapping_add((i % 7) as u8)
            })
            .collect();
        let mem = CmParams::max();
        let payload = encode_line_col_mm_wide_long_table28_block(&data, &mem);
        assert_eq!(payload[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28);
        let mut out = Vec::new();
        decode_block_with_dicts(&payload, &mut out, data.len(), &CmParams::wide(), &|_| None)
            .expect("a 98 payload must decode through the container's base parameters");
        assert_eq!(out, data, "method 98: decoded bytes");
        // The declared figure, and the table size it recovers.
        let mut hpos = 1usize;
        let declared = crate::varint::read_varint(&payload, &mut hpos).expect("declared memory");
        let lane = payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28, declared)
            .expect("method 98 names a parameter record");
        assert_eq!(lane.mem_bits, 28, "98 recovers the table it declared");
        // What the *reader* divides its budget by is `declared_memory`, which prices the
        // larger of the payload's figure and the model it will build - the pair table and
        // the mixer are priced there and not in the declaration, which is why the two
        // figures differ by ~7.6 MiB and why the budget follows the larger one.
        assert_eq!(
            declared_memory(&payload),
            model_bytes(&lane),
            "the reader prices what it allocates, not the smaller declaration"
        );
        assert!(
            model_bytes(&lane) > declared,
            "the model is larger than the figure it declares, so the budget follows it"
        );
        assert_eq!(
            declared, 1_090_584_576,
            "2^28 four-byte slots (1 GiB) + 2 x 4 B x 2^20 match slots + 64 KiB + 8 MiB t_long"
        );
        // ... and no other id may reach it, even from the same figure.
        assert_eq!(
            mem_bits_from_declared(declared, Model::V29, false, LONG_TABLE_BYTES),
            27,
            "every other id clamps the same declaration back to 2^27"
        );
        assert_eq!(
            mem_ceiling_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE),
            27,
            "92 keeps the ceiling it shipped with"
        );
        assert_eq!(
            mem_ceiling_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28),
            28
        );
        // The encoder forces the size rather than taking the caller's: 98 *is* the 2^28
        // lane, and a caller holding a smaller table must not be able to write a 98 payload
        // that is 92's with a different byte. (The pin module's header writes 2^18 on
        // purpose and decodes there - a payload is self-describing under every CM id - but
        // no lane encoder can reach that state.)
        let small = {
            let mut p = CmParams::max();
            p.mem_bits = 20;
            encode_line_col_mm_wide_long_table28_block(&data, &p)
        };
        let mut hpos = 1usize;
        let d2 = crate::varint::read_varint(&small, &mut hpos).expect("declared memory");
        assert_eq!(d2, declared, "98 declares 2^28 whatever the caller holds");
        assert_eq!(
            payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28, d2).map(|p| p.mem_bits),
            Some(28)
        );
    }

    /// Method 99 is 97's lane at 98's table: the same three x86 bits, the same declared
    /// figure, and a reader that knows the id recovers the width it was written with.
    ///
    /// The four things asserted here are the four that can go wrong with an id that is a
    /// *combination* of two others, and each one has bitten a previous round:
    ///
    /// 1. the switch word is 97's, not 98's and not the fine/unioned value (the `matches!`
    ///    lists in `params_for_method_inner` and `sharp_apm` are two, and §141 records a
    ///    round where only one of them was patched - the block then decoded to the right
    ///    number of wrong bytes);
    /// 2. the declared figure is the *same* as 98's, because the lane is the same shape -
    ///    a pair lane with the same 8 MiB `t_long` in a 1 GiB counter table;
    /// 3. a reader that knows 97 but not 99 clamps that figure back to 2^27, which is why
    ///    the combination could not ship as "97 with a bigger table" - the old reader would
    ///    build a table half the size and mis-decode the block rather than refuse it;
    /// 4. it round-trips through the container's entry point with the *caller's* base
    ///    parameters, so nothing about the lane comes from outside the payload.
    #[test]
    fn method_99_is_the_2p28_lane_at_97s_switches() {
        // Code-shaped, so the three x86 bits have something to say: the same fixture
        // `method_97_codes_the_probe_configuration_its_sweep_measured` uses.
        let mut data: Vec<u8> = Vec::new();
        for i in 0..600u32 {
            data.extend_from_slice(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
            data.extend_from_slice(&[0x8B, 0x84, 0x24, (i & 0x7f) as u8, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0x0F, 0xB6, 0xC0]); // movzx eax, al
            data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
            data.extend_from_slice(&[0x05, (i >> 8) as u8, 0x01, 0x00, 0x00]);
        }
        let mem = CmParams::max();
        let payload = encode_line_col_mm_wide_long_x86_table28_block(&data, &mem);
        assert_eq!(payload[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28);
        assert_eq!(
            model_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28),
            Ok(Model::V29),
            "99 is 97's model"
        );
        // (1) 97's fourth word, and only 97's: no finer slot, no region class.
        assert_eq!(
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28),
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86),
            "99's switches are 97's exactly"
        );
        assert_eq!(
            method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28) & X86_REGION,
            0,
            "the region class stays probe-only"
        );
        // (2) the figure, byte for byte 98's.
        let mut hpos = 1usize;
        let declared = crate::varint::read_varint(&payload, &mut hpos).expect("declared memory");
        assert_eq!(
            declared, 1_090_584_576,
            "2^28 four-byte slots (1 GiB) + 2 x 4 B x 2^20 match slots + 64 KiB + 8 MiB t_long"
        );
        let (declared98, priced98) = {
            let p98 = encode_line_col_mm_wide_long_table28_block(&data, &mem);
            let mut at = 1usize;
            (
                crate::varint::read_varint(&p98, &mut at).expect("declared memory"),
                declared_memory(&p98),
            )
        };
        assert_eq!(declared, declared98, "99 declares what 98 declares");
        // The reader prices a *little* more for 99 than for 98, and the difference is the
        // one place the three x86 bits are not free: `model_bytes` sizes the mixer's weight
        // vector by its input count, and the window is four more inputs (`X86_WINDOW`) on
        // 32,768 contexts - 4 * 32,768 * 4 B = 524,288 B. That is not a table (§141.5's
        // point) and it is three orders of magnitude below the table both ids hold; it is
        // recorded here because "99 costs what 98 costs" is the kind of sentence a format
        // doc repeats until it is false.
        assert_eq!(
            declared_memory(&payload) - priced98,
            (X86_WINDOW * 32_768 * 4) as u64,
            "99 prices 98's tables plus the mixer's four extra inputs (32,768 contexts)"
        );
        assert_eq!(declared_memory(&payload), 1_099_842_304);
        assert_eq!(priced98, 1_099_318_016);
        let lane = payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28, declared)
            .expect("method 99 names a parameter record");
        assert_eq!(lane.mem_bits, 28, "99 recovers the table it declared");
        assert_eq!(
            mem_ceiling_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86_TABLE28),
            28,
            "99 is the second id allowed the wide table"
        );
        assert_eq!(
            declared_memory(&payload),
            model_bytes(&lane),
            "the reader prices what it allocates, not the smaller declaration"
        );
        // (3) 97 keeps its ceiling, so the same figure reads back as 27 through 97's
        // record - which is the mis-decode the id exists to prevent.
        assert_eq!(
            payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_X86, declared).map(|p| p.mem_bits),
            Some(27),
            "a reader that knows 97 but not 99 rebuilds a 2^27 table, so the id is load-bearing"
        );
        // (4) the round trip, through the container entry point and a caller that holds
        // none of the lane's parameters.
        let mut back = Vec::new();
        decode_block_with_dicts(&payload, &mut back, data.len(), &CmParams::wide(), &|_| {
            None
        })
        .expect("a 99 payload must decode through the container's base parameters");
        assert_eq!(back, data, "method 99 round-trips");
        // And the table is not a no-op on this fixture: the wider lane re-codes the bytes,
        // so a pin cannot pass by accident on a payload that is 97's. The body starts after
        // the method byte and the `mem` varint, which is read rather than assumed.
        let p97 = encode_line_col_mm_wide_long_x86_block(&data, &CmParams::max());
        assert_eq!(p97[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_X86);
        let body_of = |payload: &[u8]| {
            let mut at = 1usize;
            crate::varint::read_varint(payload, &mut at).expect("declared memory");
            payload[at..].to_vec()
        };
        assert_ne!(
            body_of(&payload),
            body_of(&p97),
            "99's table is wider than 97's, so the coded body differs"
        );
    }

    /// Method 100 is 98's lane with method 88's schedule, and nothing else.
    ///
    /// The id is a *combination* of two shipped ones, so the test that matters is that it
    /// is exactly the combination and not a third thing: every parameter `params_for_method`
    /// derives for 100 has to be either 98's or the three schedule knees 88 sets, and the
    /// two ids it combines have to keep their own records unchanged. It is written as a
    /// four-part assertion for the same reasons `method_99_is_the_2p28_lane_at_97s_switches`
    /// is:
    ///
    /// 1. the rate words and the long-context word are 98's, and the *only* difference
    ///    between the two `CmParams` is the schedule - asserted field by field, so a later
    ///    lane cannot quietly ride along on this id;
    /// 2. the schedule is really applied (the knees are `LR_CTX_SCHED`, not the defaults),
    ///    and it is applied *because* of the `exp` bit, so the same body cannot be read
    ///    without it;
    /// 3. the ceiling is 2^28 and the payload declares 98's figure byte for byte, while 92
    /// Method 102 is method 36 with the APM/SSE adaptation shift moved from 6 to 7, and
    /// with nothing else moved.
    ///
    /// This is the narrowest difference between two ids in this table, so it is the one
    /// that most needs an assertion rather than a comment: the constant is decoder
    /// behaviour that no payload field carries, which is why a reader that does not know
    /// the id has to refuse the block by name. Four things are checked.
    ///
    /// 1. the parameter records differ in exactly one field, `apm_rate`;
    /// 2. the model and the switch words are 36's, so 102 allocates nothing 36 does not;
    /// 3. the body differs from 36's on both a text-shaped and a binary-shaped block, so
    ///    the constant is live arithmetic and not a comment - and it is *larger* on the
    ///    text fixture, which is why 36 keeps every corpus that prefers 6;
    /// 4. it round-trips through the container's entry point, with the caller's base
    ///    parameters the method byte has to override.
    #[test]
    fn method_102_is_method_36_with_the_apm_rate_at_seven() {
        let a = params_for_method(METHOD_CM_WIDE_V6_APM).expect("36's record");
        let b = params_for_method(METHOD_CM_WIDE_V6_APM7).expect("102's record");
        assert_eq!(a.apm_rate, 6, "36 is the shipped rate");
        assert_eq!(b.apm_rate, 7, "102 halves the APM's learning rate");
        let mut moved = a;
        moved.apm_rate = 7;
        assert_eq!(moved, b, "102 is 36 with one field moved and nothing else");
        assert_eq!(model_for_method(METHOD_CM_WIDE_V6_APM7), Ok(Model::V6));
        assert_eq!(method_switches(METHOD_CM_WIDE_V6_APM7), method_switches(36));
        assert_eq!(method_exp3(METHOD_CM_WIDE_V6_APM7), 0);
        assert_eq!(method_exp4(METHOD_CM_WIDE_V6_APM7), 0);
        assert_eq!(
            mem_ceiling_for_method(METHOD_CM_WIDE_V6_APM7),
            mem_ceiling_for_method(METHOD_CM_WIDE_V6_APM),
            "the constant is not a table size: both declare 2^27 at most"
        );
        assert_eq!(
            decoder_mem_bytes(&b),
            decoder_mem_bytes(&a),
            "a reader prices the same memory, so the pool charge cannot move"
        );
        let mut text = Vec::new();
        for _ in 0..120u32 {
            text.extend_from_slice(
                b"the quick brown fox jumps over the lazy dog; and then.

",
            );
        }
        let mut bin: Vec<u8> = Vec::new();
        for i in 0..1500u32 {
            bin.extend_from_slice(&[0x48, 0x89, 0xE5, 0x8B, 0x84, 0x24, (i & 0x7f) as u8]);
            bin.extend_from_slice(&[0x0F, 0xB6, 0xC0, 0xE8, (i & 0xff) as u8, 0x00, 0x00, 0x00]);
        }
        let mem = CmParams::max();
        for data in [&text, &bin] {
            let six = encode_wide_v6_apm_block(data, &mem);
            let seven = encode_wide_v6_apm7_block(data, &mem);
            assert_eq!(seven[0], METHOD_CM_WIDE_V6_APM7);
            assert_ne!(
                six[1..],
                seven[1..],
                "the constant changes the coded bytes, so it is not a comment"
            );
            let mut back = Vec::new();
            decode_block_with_dicts(&seven, &mut back, data.len(), &mem, &|_| None)
                .expect("102 round-trips");
            assert_eq!(&back, data, "102 decodes to its input");
        }
    }

    ///    handed the same figure reads back 2^27 - which is what makes the id load-bearing;
    /// 4. it round-trips through the container's entry point with the *caller's* base
    ///    parameters, and the body differs from 98's, so the pin cannot pass by accident.
    #[test]
    fn method_100_is_the_2p28_lane_with_the_schedule() {
        // Text-shaped, then binary-shaped: the schedule is a mixer property and must not
        // depend on the block looking like the corpus it was priced on.
        let mut text = Vec::new();
        for _ in 0..40u32 {
            text.extend_from_slice(
                b"the quick brown fox jumps over the lazy dog; and then the dog, \
                  having been jumped over, said nothing at all about it.\r\n",
            );
        }
        let mut bin: Vec<u8> = Vec::new();
        for i in 0..800u32 {
            bin.extend_from_slice(&[0x48, 0x89, 0xE5, 0x8B, 0x84, 0x24, (i & 0x7f) as u8]);
            bin.extend_from_slice(&[0x0F, 0xB6, 0xC0, 0xE8, 0x10, 0x00, 0x00, 0x00]);
        }
        let mem = CmParams::max();
        for data in [&text, &bin] {
            let payload = encode_line_col_mm_wide_long_lr_table28_block(data, &mem);
            assert_eq!(payload[0], METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28);
            assert_eq!(
                model_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28),
                Ok(Model::V29),
                "100 is 98's model"
            );
            // (1) 98's three words, and 88's schedule on top - the combination, both halves.
            assert_eq!(
                method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28),
                method_exp4(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28),
                "100's long-context word is 98's exactly"
            );
            assert_eq!(
                method_exp3(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28),
                method_exp3(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28),
                "100's match-model word is 98's exactly"
            );
            let (exp100, exp2_100) =
                method_switches(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28).expect("100's words");
            let (exp98, exp2_98) =
                method_switches(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28).expect("98's words");
            assert_eq!(exp2_100, exp2_98, "100's second word is 98's exactly");
            assert_eq!(
                exp100,
                exp98 | LR_CTX,
                "100's first word is 98's plus the schedule bit - one bit, and it is 88's"
            );
            assert_eq!(
                exp100, LINE_COL_MM_WIDE_LR_EXP,
                "and that word is 88's `exp`"
            );
            let a = params_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28).expect("100");
            let b = params_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_TABLE28).expect("98");
            // (2) the schedule is applied, and it is the only field that differs.
            //
            // The `exp` *bit* is `method_switches`' job (assertion (1) above), not this
            // table's: every rate record is built from `CmParams::max()`, whose `exp` is 0,
            // and the switches are applied on top of it by `decode_inner`. What this table
            // has to carry is the three knees, because they are decoder constants and not
            // switches - which is exactly why `params_for_method` applies them explicitly.
            let (w1, w2, cool) = LR_CTX_SCHED;
            assert_eq!((a.lr_warm1, a.lr_warm2, a.lr_cool), (w1, w2, cool));
            assert_eq!(
                (b.lr_warm1, b.lr_warm2, b.lr_cool),
                (4, 16, 96),
                "98 keeps the shipped knees, so the two ids are not the same record"
            );
            assert_ne!(a.lr_warm1, b.lr_warm1, "the schedule is what the id buys");
            assert_eq!(a.exp, b.exp, "neither record carries a switch word's bit");
            let mut b_plus_sched = b;
            apply_lr_ctx_sched(&mut b_plus_sched, true);
            // `CmParams` is not `PartialEq`, and should not become so for a test, so the
            // "nothing else differs" assertion is field by field. Every field is compared,
            // so a later lane cannot quietly ride along on this id.
            assert_eq!(a.adaptive, b_plus_sched.adaptive);
            assert_eq!(a.sse_weights, b_plus_sched.sse_weights);
            assert_eq!(a.match_conf, b_plus_sched.match_conf);
            assert_eq!(a.apm_rate, b_plus_sched.apm_rate);
            assert_eq!(a.mem_bits, b_plus_sched.mem_bits);
            assert_eq!(a.rate, b_plus_sched.rate);
            assert_eq!(a.mixer_lr, b_plus_sched.mixer_lr);
            assert_eq!(
                (a.lr_warm1, a.lr_warm2, a.lr_cool, a.lr_warm_step),
                (
                    b_plus_sched.lr_warm1,
                    b_plus_sched.lr_warm2,
                    b_plus_sched.lr_cool,
                    b_plus_sched.lr_warm_step
                ),
                "100 is 98 with the schedule applied and nothing else"
            );
            assert_eq!(a.model, b_plus_sched.model);
            assert_eq!(a.record, b_plus_sched.record);
            assert_eq!(a.sharp_apm, b_plus_sched.sharp_apm);
            assert_eq!(a.exp, b_plus_sched.exp);
            assert_eq!(a.exp2, b_plus_sched.exp2);
            assert_eq!(a.exp3, b_plus_sched.exp3);
            assert_eq!(a.exp4, b_plus_sched.exp4);
            assert_eq!(a.big_match, b_plus_sched.big_match);
            // (3) the ceiling, the declaration, and the id that is load-bearing for it.
            let mut hpos = 1usize;
            let declared =
                crate::varint::read_varint(&payload, &mut hpos).expect("declared memory");
            let p98 = encode_line_col_mm_wide_long_table28_block(data, &mem);
            let mut at98 = 1usize;
            assert_eq!(
                declared,
                crate::varint::read_varint(&p98, &mut at98).expect("declared memory"),
                "100 declares what 98 declares"
            );
            assert_eq!(
                mem_ceiling_for_method(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28),
                28,
                "the third id allowed the wide table"
            );
            assert_eq!(
                payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_LR_TABLE28, declared)
                    .map(|p| p.mem_bits),
                Some(28),
                "100 recovers the table it declared"
            );
            assert_eq!(
                payload_params(METHOD_CM_LINE_COL_MM_WIDE_LONG_AGREE, declared)
                    .map(|p| p.mem_bits),
                Some(27),
                "a reader that knows 92 but not 100 rebuilds a 2^27 table, so the id is load-bearing"
            );
            // (4) the round trip through the container entry point, and a body that is not
            // 98's - so the pin cannot pass by accident on a payload that is already 98's.
            let mut back = Vec::new();
            decode_block_with_dicts(&payload, &mut back, data.len(), &CmParams::wide(), &|_| {
                None
            })
            .expect("a 100 payload must decode through the container's base parameters");
            assert_eq!(&back, data, "method 100 round-trips");
            let body_of = |payload: &[u8]| {
                let mut at = 1usize;
                crate::varint::read_varint(payload, &mut at).expect("declared memory");
                payload[at..].to_vec()
            };
            assert_ne!(
                body_of(&payload),
                body_of(&p98),
                "the schedule changes the coded body, so it is not a comment"
            );
        }
    }

    fn build(method: u8, data: &[u8]) -> Vec<u8> {
        let p = params(method);
        assert_eq!(
            p.model,
            model_for_method(method).unwrap(),
            "method {method}"
        );
        let mut out = Vec::new();
        out.push(method);
        if is_filtered(method) {
            out.push(crate::filters::FILTER_X86);
        }
        // The bytes the coder runs over, and how many of them are primed rather than
        // coded: only the dictionary lane has a nonzero base.
        let mut base = 0usize;
        let coded: Vec<u8>;
        if method == METHOD_CM_EXPERIMENT {
            // Three switch words, then the table size itself (the probe declares it).
            for _ in 0..3 {
                crate::varint::write_varint(&mut out, 0);
            }
            crate::varint::write_varint(&mut out, p.mem_bits as u64);
            coded = data.to_vec();
        } else if method == METHOD_CM_COLUMN {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let transposed = crate::filters::column_encode(data)
                .expect("the fixture is a fixed-schema table, so the column lane takes it");
            crate::varint::write_varint(&mut out, transposed.len() as u64);
            coded = transposed;
        } else if method == METHOD_CM_LINE_TS {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let (stream, first) = crate::logts::encode(data)
                .expect("the fixture is a stamped log, so the timestamp lane takes it");
            crate::varint::write_varint(&mut out, stream.len() as u64);
            crate::varint::write_varint(&mut out, first);
            coded = stream;
        } else if method == METHOD_CM_LINE_TS_LANE {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let l = crate::logts::encode_lanes(data)
                .expect("the fixture is a stamped log, so the delta lane takes it");
            crate::varint::write_varint(&mut out, l.lines as u64);
            crate::varint::write_varint(&mut out, l.first_ms);
            crate::varint::write_varint(&mut out, l.width as u64);
            coded = l.stream;
        } else if method == METHOD_CM_LINE_TS_TPL {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let l = crate::logts::encode_lanes(data)
                .expect("the fixture is a stamped log, so the template lane takes it");
            let planes_at = l.stream.len() - l.width * l.lines;
            let g = crate::ltpl::encode_body(&l.stream[..planes_at])
                .expect("the fixture's body lane is a templated one");
            crate::varint::write_varint(&mut out, l.lines as u64);
            crate::varint::write_varint(&mut out, l.first_ms);
            crate::varint::write_varint(&mut out, l.width as u64);
            crate::varint::write_varint(&mut out, g.len() as u64);
            let mut stream = g;
            stream.extend_from_slice(&l.stream[planes_at..]);
            coded = stream;
        } else if method == METHOD_CM_LINE_COL_TS {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let (stream, l) = crate::recdate::encode(data)
                .expect("the fixture is a dated table, so the record-date lane takes it");
            crate::varint::write_varint(&mut out, stream.len() as u64);
            crate::varint::write_varint(&mut out, l.first);
            crate::varint::write_varint(&mut out, l.off as u64);
            coded = stream;
        } else if method == METHOD_CM_COL_TS {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let (body, l) = crate::rectab::encode(data)
                .expect("the fixture is a dated table, so the columnar lane takes it");
            crate::varint::write_varint(&mut out, body.len() as u64);
            crate::varint::write_varint(&mut out, l.ts_col as u64);
            crate::varint::write_varint(&mut out, l.first);
            coded = body;
        } else if method == METHOD_CM_JSON_KEYS {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let body = crate::jsonkeys::encode(data)
                .expect("the fixture is JSON Lines, so the name-id lane takes it");
            crate::varint::write_varint(&mut out, body.len() as u64);
            coded = body;
        } else if is_dictionary(method) {
            crate::varint::write_varint(&mut out, DICT_ID as u64);
            crate::varint::write_varint(&mut out, DICT.len() as u64);
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            let mut combined = Vec::with_capacity(DICT.len() + data.len());
            combined.extend_from_slice(DICT);
            combined.extend_from_slice(data);
            base = DICT.len();
            coded = combined;
        } else {
            crate::varint::write_varint(&mut out, decoder_mem_bytes(&p));
            if is_record(method) {
                crate::varint::write_varint(&mut out, RECORD as u64);
            }
            coded = if is_filtered(method) {
                crate::filters::encode(crate::filters::FILTER_X86, data)
            } else {
                data.to_vec()
            };
        }
        // The declared figure has to recover the table size the model was built at,
        // or the payload is not self-describing and no decoder can read it.
        if method != METHOD_CM_EXPERIMENT {
            assert_eq!(
                mem_bits_from_declared(
                    decoder_mem_bytes(&p),
                    p.model,
                    p.big_match,
                    extra_table_bytes(p.exp4, p.x86b_kind)
                ),
                p.mem_bits,
                "method {method}: the declared memory must recover the table size"
            );
        }
        let mut m = CmModel::new(&p);
        if base > 0 {
            m.prime(&coded[..base]);
        }
        {
            let mut rc = RangeEncoder::new(&mut out);
            for pos in base..coded.len() {
                m.new_byte(&coded, pos);
                let byte = coded[pos];
                for j in (0..8).rev() {
                    let bit = ((byte >> j) & 1) as u32;
                    let p1 = m.predict();
                    rc.encode_bit_prob(P_MAX - p1, bit);
                    m.update(bit);
                }
            }
            rc.finish();
        }
        out
    }

    /// Decode the way the container does: through `decode_block_with_dicts`, with a
    /// caller parameter set that the method byte must override completely.
    fn decode(method: u8, payload: &[u8], len: usize) -> crate::error::Result<Vec<u8>> {
        let mut out = Vec::new();
        decode_block_with_dicts(payload, &mut out, len, &CmParams::max(), &|id| {
            (id == DICT_ID).then_some(DICT)
        })?;
        assert_eq!(out.len(), len, "method {method}: decoded length");
        Ok(out)
    }

    fn xxh(data: &[u8]) -> u64 {
        crate::xxh64::xxh64(data)
    }

    /// The pins. `(method, payload_len, payload_xxh64)`, ascending by method.
    ///
    /// A failure here means one of two things, and the message cannot tell them
    /// apart by itself: the *format* changed (then `the format definition` §5.1.3 changed with it,
    /// every id in this table moves, and the digests are re-measured in the same
    /// commit), or the *code* changed how an archive written yesterday decodes (then
    /// the change is what has to go). One id moving alone is almost always the
    /// second; all of them moving is almost always the first.
    const PINS: &[(u8, usize, u64)] = &[
        (2, 389, 0xc66853bfcd06f611),
        (4, 390, 0x973ae48a95121639),
        (7, 369, 0x30147351aa1b9958),
        (8, 323, 0x8d02dd239fc8ad7c),
        (9, 385, 0x47469db1a64129d4),
        (10, 386, 0x6659e85429a8d3dc),
        (11, 317, 0xacf4952c080452d3),
        (12, 316, 0x7462847f3d394b85),
        (13, 354, 0x194acb00aa0eaa3d),
        (14, 388, 0xfcb8abf8c872ba56),
        (15, 389, 0x5989259fce30f97f),
        (16, 319, 0xb74a7cc09d41e0ed),
        (17, 355, 0x71b4a869daf772f3),
        (18, 392, 0x167ead34b2ee53aa),
        (19, 393, 0xd20c3361bf8f5d86),
        (20, 322, 0xced723c87eb8ff39),
        (21, 356, 0x15f44698bd9cafa8),
        (22, 320, 0x79ecef130aaaf22d),
        (23, 352, 0x9a77913c9c8be810),
        (24, 256, 0xba4efef97bf8ae86),
        (25, 251, 0x1e573bb0c131f7e5),
        (28, 250, 0x1cdcb601074ff116),
        (29, 242, 0x2dea2246068007e3),
        (30, 247, 0x2e10276fa6314341),
        (33, 249, 0x9a9071a8531afb73),
        (34, 257, 0x0199cb0389266a95),
        (35, 258, 0xcb7ccb5dbb5a282c),
        (36, 248, 0xf1514de917419b9a),
        (37, 254, 0x404d7e0718dc2c59),
        (38, 257, 0x4f192a00d188fa8d),
        (41, 257, 0x79fa0ec286a9991a),
        (43, 194, 0xa3cfd7fc0935bbdd),
        (45, 194, 0x23ae2c1d837362dd),
        (46, 236, 0x924e1c75162b7c64),
        (47, 228, 0x4efd431ae21c1e8a),
        (48, 224, 0xb90956f7c721d44a),
        (49, 250, 0x449a8bde4891b33d),
        (51, 231, 0x4efbf0ab946ed795),
        (52, 236, 0x6101b2d447a7d6a0),
        (53, 248, 0x988071b2d645f011),
        (55, 250, 0xe027a228fe138f24),
        (56, 240, 0x336e1c92de1c217f),
        (57, 250, 0xce1af13dc9ab4b40),
        (58, 250, 0xeb7bb54f73a298cd),
        (62, 268, 0x474a0410e1b23336),
        (63, 268, 0xd88bcebcf716dc7b),
        (64, 267, 0x8ab0e98ee5bb6225),
        (65, 265, 0x6a85736ddda3a504),
        (66, 253, 0x5db64c581d02762f),
        (67, 253, 0xa1cdde3ef130cd11),
        (68, 267, 0xdddfe4cff8b3b5cd),
        (69, 268, 0x33495ae5e3193fea),
        (70, 283, 0x2db47756135062d8),
        (71, 263, 0x5b83c60345577f92),
        (74, 265, 0xb91233ad2feafe3a),
        (75, 267, 0x120c35dad7bc3104),
        (78, 253, 0xbdd05cfc8c72d209),
        (79, 396, 0x7b374f45080ceb25),
        (80, 254, 0xef5fda707fc16b77),
        (81, 265, 0x1da5bedd79f362bf),
        (82, 231, 0x9f80f53773b7ba93),
        (83, 231, 0x94b9ae54b633ece0),
        (84, 226, 0xe0bffaa3858c8fd6),
        (85, 254, 0xe3e8d1dec3ec9a15),
        (86, 254, 0x0c1bd50b4001ccf9),
        // 87 was pinned at (162, 0xfc4b…), which is the payload the *test's* parameter
        // set wrote before the id was added to `params_for_method`'s sharpened-selector
        // list: the shipped builder sets `sharp_apm`, the pin's did not, so the pins were
        // freezing a stream no archive ever contained. The digest below is what
        // `encode_line_col_ts_block` writes, and the archives on disk are unchanged —
        // this is a pin corrected to the lane, not a format change.
        (87, 167, 0xe186e9ed6a714cd7),
        (88, 194, 0xda5f9718208ed244),
        (89, 231, 0xc09407dde56315a5),
        (90, 392, 0xfba616360cf89372),
        (91, 228, 0x3f7d1a58a76697a6),
        (92, 228, 0xfc19af028882aa59),
        // 93 is 90's lane over a template model of its body, pinned against the same
        // stamped log. It is 50 bytes smaller than 90's payload on that fixture (342
        // against 392), which is the direction the container measures on `logs`.
        (93, 342, 0x4fabc94f2732adf8),
        (94, 228, 0x391ee763318f1c99),
        (95, 162, 0x992c98b271e29010),
        (96, 860, 0xd32770a1c8a16629),
        (97, 218, 0x912fb276e2f78661),
        (98, 228, 0xd7f0fbfddc04dba0),
        (99, 218, 0xf52b0d6e5de3eb72),
        (100, 194, 0x61f1a8785f53d7e5),
        // 101 is 97's lane with the second-order instruction context, so its stream is not
        // 97's and its payload is three bytes shorter on this fixture. The row is the
        // statement that the lane is frozen: 97 re-reads as itself, every id below it
        // re-reads as itself, and this one re-reads as the bytes it wrote.
        (101, 215, 0x0904604b01dcfe85),
        (102, 252, 0x4340c402cddbb411),
    ];

    /// The digest of [`fixture`]: what every one of the pins has to decode to.
    ///
    /// One value, not 56, because the method byte decides how the bytes are coded
    /// and never what they are: every frozen id has to hand this exact block back.
    const DECODED_XXH64: u64 = 0xf8cc315f1b76fa76;

    /// The digest of [`log_fixture`]: what method 79 has to hand back. A second value
    /// because the timestamp lane is the one id that cannot code [`fixture`] - its
    /// transform declines a block whose lines are not stamped, and a payload it declined
    /// is a stored one.
    const TS_DECODED_XXH64: u64 = 0xeef48eb076c584ee;

    /// The digest of [`date_fixture`]: what method 87 has to hand back. A third value
    /// for the same reason as the second - a transform that declines cannot code an
    /// input it does not model, and a *stored* payload would pin nothing.
    const RDATE_DECODED_XXH64: u64 = 0xc79e45728cff7146;

    /// The digest of [`json_fixture`]: what method 96 has to hand back. A fourth value for
    /// the same reason again: the name-id lane declines a block that is not JSON, and the
    /// table fixture is a CSV.
    const JK_DECODED_XXH64: u64 = 0x5e82953e5d4acfe4;

    #[test]
    fn every_frozen_method_id_matches_its_pinned_payload_and_decodes_the_pinned_bytes() {
        let mut failures: Vec<String> = Vec::new();
        let mut regenerated: Vec<(u8, usize, u64)> = Vec::new();
        for &(method, len, hash) in PINS {
            let fx = input_for(method);
            let want = match method {
                METHOD_CM_LINE_TS | METHOD_CM_LINE_TS_LANE | METHOD_CM_LINE_TS_TPL => {
                    TS_DECODED_XXH64
                }
                METHOD_CM_LINE_COL_TS | METHOD_CM_COL_TS => RDATE_DECODED_XXH64,
                METHOD_CM_JSON_KEYS => JK_DECODED_XXH64,
                _ => DECODED_XXH64,
            };
            let payload = build(method, &fx);
            regenerated.push((method, payload.len(), xxh(&payload)));
            match decode(method, &payload, fx.len()) {
                Ok(back) => {
                    if let Some(at) = back.iter().zip(fx.iter()).position(|(a, b)| a != b) {
                        failures.push(format!(
                            "method {method}: decoded byte {at} is {:#04x}, the fixture has {:#04x}",
                            back[at], fx[at]
                        ));
                    } else if xxh(&back) != want {
                        failures.push(format!(
                            "method {method}: decoded bytes hash to {:#018x}, pinned {:#018x}",
                            xxh(&back),
                            want
                        ));
                    }
                }
                Err(e) => failures.push(format!("method {method}: {e:?}")),
            }
            if payload.len() != len {
                failures.push(format!(
                    "method {method}: payload is {} bytes, pinned {len}",
                    payload.len()
                ));
            } else if xxh(&payload) != hash {
                failures.push(format!(
                    "method {method}: payload hashes to {:#018x}, pinned {:#018x}",
                    xxh(&payload),
                    hash
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {} frozen CM method bytes changed what they write or decode:\n  {}\n\n\
             The table these runs produce, if the format change is intended:\n{}",
            failures.len().min(PINS.len()),
            PINS.len(),
            failures.join("\n  "),
            regenerated
                .iter()
                .map(|(m, l, h)| format!("        ({m}, {l}, {h:#018x}),"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// The pin table has to cover *every* method byte this build implements, once.
    /// Without this, adding a lane to `model_for_method` would leave that lane
    /// unpinned and the hole this module exists to close would reopen one method at
    /// a time.
    #[test]
    fn the_pins_cover_exactly_the_method_bytes_this_build_implements() {
        let implemented: Vec<u8> = (0..=255u8)
            .filter(|&m| model_for_method(m).is_ok())
            .collect();
        let pinned: Vec<u8> = PINS.iter().map(|r| r.0).collect();
        assert_eq!(
            implemented, pinned,
            "every method byte `model_for_method` accepts must be pinned, once, in \
             ascending order"
        );
        // A frozen byte that `params_for_method` does not know falls through to the
        // *caller's* parameter set, so the same payload decodes differently depending
        // on who opened it. That is the hole `METHOD_CM` (2) fell into in 1.0.
        for &m in &pinned {
            assert!(
                params_for_method(m).is_some(),
                "method {m} carries no parameter record of its own"
            );
        }
    }

    /// Prints the digests the two tests above assert. This is how the table is
    /// re-measured after an intended format change; the suite does not run it.
    #[test]
    #[ignore]
    fn dump_the_pin_table() {
        println!("    const PINS: &[(u8, usize, u64)] = &[");
        for m in 0..=255u8 {
            if model_for_method(m).is_err() {
                continue;
            }
            let fx = input_for(m);
            let payload = build(m, &fx);
            let back = decode(m, &payload, fx.len()).expect("decode");
            assert_eq!(back, fx, "method {m} does not round-trip");
            println!("        ({m}, {}, {:#018x}),", payload.len(), xxh(&payload));
        }
        println!("    ];");
        println!("    const DECODED_XXH64: u64 = {:#018x};", xxh(&fixture()));
        println!(
            "    const TS_DECODED_XXH64: u64 = {:#018x};",
            xxh(&log_fixture())
        );
        println!(
            "    const RDATE_DECODED_XXH64: u64 = {:#018x};",
            xxh(&date_fixture())
        );
        println!(
            "    const JK_DECODED_XXH64: u64 = {:#018x};",
            xxh(&json_fixture())
        );
    }
}

/// Adversarial an earlier sweep: the CM prefetch.
///
/// [`CmModel::prefetch_next`] makes two claims: no address it computes is outside the
/// counter table, and the slots it asks for are the slots [`CmModel::feed`] reads. Both are
/// properties of the *model*, so they are checked here over every model the format can name,
/// every combination of the probe bits that push a slot, and every bit context a byte can
/// have - with the reads `feed` makes recorded through a `SlotRead` that delegates to the
/// same `p0`. See the earlier notes for what was measured and why the
/// 8th bit of each byte is the one case where the two sets differ.
#[cfg(test)]
mod adversarial_round9 {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static SEEN: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    }

    /// Every slot `feed` reads, recorded. Same read as `GenericRead`, so the value fed
    /// to the mixer and the training it feeds are the ones the model always saw.
    struct RecordRead;
    impl SlotRead for RecordRead {
        #[inline(always)]
        fn read(m: &CmModel, idx: usize, g: usize) -> u32 {
            SEEN.with(|s| s.borrow_mut().push((idx, g)));
            GenericRead::read(m, idx, g)
        }
    }

    const MODELS: &[Model] = &[
        Model::V1,
        Model::V2,
        Model::V3,
        Model::V4,
        Model::V5,
        Model::V6,
        Model::V7,
        Model::V10,
        Model::V11,
        Model::V14,
        Model::V16,
        Model::V17,
        Model::V18,
        Model::V19,
        Model::V20,
        Model::V21,
        Model::V22,
        Model::V23,
        Model::V26,
        Model::V28,
    ];

    fn params(model: Model, exp: u16, exp2: u16, record: usize) -> CmParams {
        let mut p = CmParams::max();
        p.model = model;
        p.mem_bits = 16;
        p.exp = exp;
        p.exp2 = exp2;
        // `record` is a property of the block (method 33 carries it), not of the model, so
        // the three record contexts are only live when it is non-zero. Both halves matter:
        // `next_slots` guards them on `record > 0` exactly as `feed` does.
        p.record = record;
        p
    }

    /// Every probe bit that pushes a slot, and the two model-side ones that change the
    /// counter layout (`exp` 16 = merged pair slots, `exp2` 0x400 = the byte table).
    const EXP_BITS: &[u16] = &[0, 16];
    const EXP2_BITS: &[u16] = &[0x10, 0x20, 0x80, 0x100, 0x4000, 0x400, 0x2000, 0x800, 0x40];

    #[test]
    fn the_prefetch_asks_for_exactly_the_slots_feed_reads_and_stays_in_the_table() {
        let mut checked = 0usize;
        let mut prefetched = 0usize;
        for &model in MODELS {
            for &record in &[0usize, 4] {
                for &exp in EXP_BITS {
                    for bits in 0u32..(1 << 5) {
                        let mut probe_bits = 0u16;
                        for (k, &b) in [0x10u16, 0x20, 0x80, 0x100, 0x4000].iter().enumerate() {
                            if bits & (1 << k) != 0 {
                                probe_bits |= b;
                            }
                        }
                        for &extra in EXP2_BITS {
                            let exp2 = probe_bits | extra;
                            let mut p = params(model, exp, exp2, record);
                            // The long-context word, which the loop above does not vary: the
                            // shared bits add four slots to the prefetch list and the dedicated
                            // ones add none, so both halves of the claim are exercised.
                            for &exp4 in &[0u16, LINE_COL_MM_WIDE_LONG_EXP4] {
                                p.exp4 = exp4;
                                let m = CmModel::new(&p);
                                let table_len = match m.ctr() {
                                    Ctr::Pair => m.t_pair.len(),
                                    Ctr::Tab => m.t.len(),
                                    Ctr::Other => 0,
                                };
                                let mut probe = CmModel::new(&p);
                                let nord = model.orders().len();
                                for c0 in 1u32..=511 {
                                    let mut out = [0usize; MAXINPUTS];
                                    let n = m.next_slots(c0, &mut out);
                                    assert!(
                                n <= MAXINPUTS,
                                "model {model:?} exp2 {exp2:#06x} c0 {c0}: {n} slots > MAXINPUTS {MAXINPUTS}"
                            );
                                    for &i in &out[..n] {
                                        if table_len > 0 {
                                            assert!(
                                        i < table_len,
                                        "model {model:?} exp2 {exp2:#06x} c0 {c0}: slot {i} is outside the {table_len}-slot table"
                                    );
                                        }
                                        prefetched += 1;
                                    }
                                    if table_len == 0 {
                                        continue;
                                    }
                                    SEEN.with(|s| s.borrow_mut().clear());
                                    let _ = probe.feed::<RecordRead>(c0, nord);
                                    let read: Vec<usize> =
                                        SEEN.with(|s| s.borrow().iter().map(|&(i, _)| i).collect());
                                    assert_eq!(
                                &out[..n],
                                &read[..],
                                "model {model:?} exp2 {exp2:#06x} c0 {c0}: the prefetch asks                                  for {:?} and feed reads {read:?}",
                                &out[..n]
                            );
                                    checked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        eprintln!("{checked} (model, exp2, c0) pairs agreed, {prefetched} slots bounded");
        assert!(checked > 10_000);
    }

    /// The x86 window's four slots: `feed` must read exactly what `next_slots` prefetched,
    /// **including the two slots whose precondition can be false**. The big sweep above
    /// cannot check that - it never steps the model, so `x86_live` is all-false there and
    /// the live case is untested. This drives `new_byte` over a real instruction stream
    /// first, so slot 12 (`call_col`) is live on some bytes and dead on others, and slot 14
    /// (`prev_len`) is dead only until the first instruction completes.
    #[test]
    fn the_x86_window_prefetches_exactly_the_slots_it_reads_when_they_are_live() {
        // `mov rbp,rsp` / `mov eax,[rsp+d]` / `call rel32` / `ret`, over and over, with the
        // displacement varying so the bytes are not one repeated string.
        let mut data = Vec::new();
        for i in 0..64u32 {
            data.extend_from_slice(&[0x48, 0x89, 0xE5]);
            data.extend_from_slice(&[0x8B, 0x84, 0x24, (i & 0x3f) as u8, 0, 0, 0]);
            data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00, 0xC3]);
        }
        let mut p = params(Model::V29, SELECTOR_EXP, LINE_COL_MM_WIDE_EXP2, 0);
        p.exp3 = MM_CONTINUE | MM_CONTINUE2;
        p.exp4 = X86_ROLE | X86_CALLCOL | X86_REGION | X86_ALIGN;
        let m = CmModel::new(&p);
        let table_len = m.t_pair.len();
        let nord = Model::V29.orders().len();
        let mut probe = CmModel::new(&p);
        let mut live = [0usize; 4];
        for pos in 0..data.len() {
            probe.new_byte(&data, pos);
            for (k, n) in live.iter_mut().enumerate() {
                if probe.x86_live[k] {
                    *n += 1;
                }
            }
            for c0 in [1u32, 0b101_1010, 511] {
                let mut out = [0usize; MAXINPUTS];
                let n = probe.next_slots(c0, &mut out);
                assert!(n <= MAXINPUTS);
                for &i in &out[..n] {
                    assert!(i < table_len, "slot {i} outside the {table_len}-slot table");
                }
                SEEN.with(|s| s.borrow_mut().clear());
                let _ = probe.feed::<RecordRead>(c0, nord);
                let read: Vec<usize> = SEEN.with(|s| s.borrow().iter().map(|&(i, _)| i).collect());
                assert_eq!(
                    &out[..n],
                    &read[..],
                    "pos {pos} c0 {c0}: prefetch asked for {:?}, feed read {read:?}",
                    &out[..n]
                );
            }
        }
        // Every slot has to have been live at least once, or the test proves nothing about
        // it: 11 and 13 are unconditional, 12 is live inside a call operand, 14 once an
        // instruction has completed.
        for (k, n) in live.iter().enumerate() {
            assert!(
                *n > 0,
                "x86 slot {k} was never live over {} bytes",
                data.len()
            );
        }
    }

    /// A block's counter layout is fixed by `CmModel::new` from that block's own payload, so
    /// a payload cannot switch layouts *mid-block* - and the next block must not inherit one.
    /// Six probe payloads with different `exp`/`exp2`, decoded forwards and then backwards in
    /// one process: a layout that leaked or a table that was sized for the wrong mode shows
    /// up as a wrong byte or a refusal.
    #[test]
    fn blocks_with_different_layouts_do_not_leak_into_each_other() {
        let mut data = Vec::new();
        let mut x = 0x2468_ace0u32;
        while data.len() < 900 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.extend_from_slice(
                format!(
                    "x{x:08x} alpha {}
",
                    x % 97
                )
                .as_bytes(),
            );
        }
        let mem = CmParams::max();
        let combos: &[(u16, u16)] = &[
            (0, 0),
            (0, 0x10),
            (0x10, 0x40),
            (0, 0x400),
            (0, 0x4000),
            (0, 0x1f0),
        ];
        let payloads: Vec<Vec<u8>> = combos
            .iter()
            .map(|&(e, e2)| encode_experiment(&data, &mem, e, e2))
            .collect();
        for round in 0..2 {
            let order: Vec<usize> = if round == 0 {
                (0..payloads.len()).collect()
            } else {
                (0..payloads.len()).rev().collect()
            };
            for i in order {
                assert_eq!(
                    payloads[i][0], METHOD_CM_EXPERIMENT,
                    "combo {:?} must be a probe payload for this test to mean anything",
                    combos[i]
                );
                let mut out = Vec::new();
                decode_block(&payloads[i], &mut out, data.len(), &mem)
                    .unwrap_or_else(|e| panic!("combo {:?}: {e}", combos[i]));
                assert_eq!(
                    out, data,
                    "combo {:?} decoded wrong after another layout had run",
                    combos[i]
                );
            }
        }
    }

    /// The measurement behind the one case where the prefetch's slots are *not* the slots
    /// `feed` reads: the 8th bit of a byte.
    ///
    /// `update` asks for `(c0 << 1) | bit`, and on the 8th bit `c0` is 128..=255, so it asks
    /// for 256..=511 - which `feed` never sees, because `new_byte` resets `c0` to 1 and eight
    /// shifts from 1 stay below 256. So one prefetch in eight (12.5 % of them, ~15 addresses
    /// each) is for a bit context that cannot exist, and every context hash changes at the
    /// byte boundary anyway, so those lines are stale too. A prefetch is a hint: this cannot
    /// change a byte, and `pathsafe`-style correctness is not at stake. Left in place and
    /// measured rather than guarded, because the guard is a branch in the bit loop and the
    /// only way to price it is a benchmark; see the earlier notes.
    #[test]
    fn one_prefetch_in_eight_asks_for_a_bit_that_cannot_exist() {
        let mut data = Vec::new();
        for i in 0..64u32 {
            data.extend_from_slice(
                format!(
                    "context {i}
"
                )
                .as_bytes(),
            );
        }
        let p = params(Model::V11, 0, 0, 0);
        let mut m = CmModel::new(&p);
        let mut asked = Vec::new();
        m.new_byte(&data, 0);
        for _ in 0..8 {
            asked.push((m.c0 << 1) | 1);
            let _ = m.predict();
            m.update(1);
        }
        // The next byte resets the context, which is what makes the 8th request moot.
        m.new_byte(&data, 1);
        assert_eq!(m.c0, 1, "a byte starts from c0 = 1");
        let fed: Vec<u32> = (0..8).map(|k| asked[k] >> 1).collect();
        assert!(
            fed.iter().all(|&c| c < 256),
            "feed's bit contexts are at most eight bits deep: {fed:?}"
        );
        let waste: Vec<u32> = asked.iter().copied().filter(|&c| c >= 256).collect();
        assert_eq!(
            waste.len(),
            1,
            "exactly one request per byte is for a context that cannot exist: {waste:?}"
        );
        assert_eq!(waste[0], asked[7], "and it is the 8th bit's");
    }
}
