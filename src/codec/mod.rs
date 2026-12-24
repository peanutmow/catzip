// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Block codec facade: the per-block chooser that lets one format cover both
//! speed and ratio extremes.
//!
//! The choice logic, the profile table and the filter policy live here; the
//! measurements behind each threshold are recorded beside the constant.
//!
//! # Block payload contract
//!
//! A block's payload is opaque to the container. It is produced by one of the
//! functions below and decoded by [`decode`] with the codec id and the declared
//! raw length. Every payload is self-describing enough that a wrong length or a
//! truncated stream is an error, never wrong bytes: the per-block XXH64 in the
//! container header already proves the stored bytes, and the engine proves the
//! raw length.

use crate::error::{Error, Result};
use crate::filters;
use crate::xxh64::xxh64;
use crate::{cm, fast, lz, pq, records};

/// Codec ids as written in the block header. Frozen at format 1.0.
pub const CODEC_STORE: u8 = 0;
pub const CODEC_FAST: u8 = 1;
pub const CODEC_LZ: u8 = 2;
pub const CODEC_CM: u8 = 3;
/// The PAQ-class lane (`pq`): the densest model, used where `Profile::Max` has already
/// decided that ratio matters more than speed.
pub const CODEC_PQ: u8 = 4;
/// Context memory the PAQ-class lane gets inside the archive: 2^29 slots of two bytes,
/// i.e. 1 GiB of tables plus 8 MiB of match tables. Measured peak RSS on an 8 MiB block
/// is well under the allocation, because a small block only touches part of the table, but
/// the charge has to cover the allocation, not the residency.
///
/// Measured on a 32 MiB enwik8 block, which is `Profile::Max`'s geometry: 2^28 gives
/// 4.645 at 0.633 MB/s against the CM lane's 4.567 at 0.425. `ultra` takes 2^29: the
/// whole-corpus ladder (the measurement log 34.1) is 21,469,019 B at 2^28 against
/// 21,265,374 B at 2^29, i.e. 0.95 % of ratio *and* 0.586 -> 0.598 MB/s, and at the
/// encoder's 4 GiB default budget four blocks still run at once, so the charge costs a
/// worker only on archives larger than about 128 MiB.
const PQ_MEM_BITS: u32 = 29;

/// Bytes a block of `len` will allocate while the PAQ lane encodes it, or 0 if the lane
/// will not run. The writer's pool budget is sized from this per block, because charging
/// the lane's 1 GiB for every block of the profile would run one worker on corpora where
/// the lane never fires (media) and cost 5x the wall time for no ratio.
/// The figure is `pq::declared_bytes`, the same function the reader uses, so the charge
/// the writer pays and the memory the model allocates cannot drift: it counts the 1 GiB
/// of counters, the 32 MiB block-tag array and the two match tables.
///
/// Whether the lane runs is decided by the *same* gate the chooser uses
/// (`pq_candidate` below): `ultra` runs it on every block of 4 MiB or more and nothing
/// else, so that test is exact. It used to be charged on `prose_like` alone, which is a
/// *narrower* test than the one that starts the lane - so a binaries or media block at
/// `ultra` held a gigabyte the pool had not been told about.
///
/// `max`'s trial is the one case the writer cannot price: the chooser asks
/// `line_dense_sample` *and* `pq_trial_worth_it`, and the second is three sample encodes
/// over the *filtered* block (64 KiB, ~0.1 s). Repeating that here would double it, and
/// deciding on the raw block instead would move which blocks take the trial - i.e. change
/// archives. Charging on the cheap gate alone is worse than not charging: `tree`,
/// `smallfiles` and `versioned` all clear 20 newlines/KiB, so `max` would go from a
/// 12-block window to 2 for a lane that mostly declines. The measured `max` overrun
/// (an earlier benchmark, 5149 MB) is the CM wave, not this lane, and that is
/// what the per-block charge below fixes.
pub fn pq_block_memory(profile: Profile, data: &[u8]) -> u64 {
    let runs = profile == Profile::Ultra && data.len() >= (4 << 20);
    if runs {
        crate::pq::declared_bytes(PQ_MEM_BITS, data.len() as u64)
    } else {
        0
    }
}

/// Filter ids. Applied before the codec and inverted after it.
pub const FILTER_NONE: u8 = 0;
pub const FILTER_BCJ: u8 = 1;
pub const FILTER_RECORDS: u8 = 2;
/// Highest codec id this build can decode. A block header or index entry that
/// names anything above it is corrupt, not "a codec from the future": ids are
/// frozen forever, so an unknown one means the archive is damaged or hostile.
pub const CODEC_MAX: u8 = CODEC_PQ;
/// The CSV columnar transform, applied to a *whole block* on the LZ lanes below
/// `mid` (`the format definition` §5.2). Same id as `filters::FILTER_COLUMN`; the CM lane codes
/// the same transform as a method (71), not as a block filter.
pub const FILTER_COLUMN: u8 = filters::FILTER_COLUMN;

/// The x86-64 long-window branch converter (`filters::x86_bcj2`): filter 1 plus every
/// RIP-relative displacement, so a 64-bit image's table and global addresses become small
/// numbers near zero instead of four bytes of address SSP. New in this revision, so a
/// reader that predates it refuses the block at this id (the format definition §5.2) rather than
/// mis-decoding it.
pub const FILTER_BCJ2: u8 = filters::FILTER_BCJ2;

/// BCJ2 plus the `0F`-prefixed RIP-relative class (`filters::x86_bcj3`): the two-byte
/// opcodes - `movss`/`movupd`/`movdqa`/`movzx`/`cmovcc` and the SSE block - address a
/// global through `rip` exactly as `mov`/`lea` do, and id 9's one-byte opcode table cannot
/// see them. Offered at `ultra` as a *third* candidate beside ids 1 and 9 and compared on
/// the payload each one produces, so a block where the extra class is a cost keeps id 9 or
/// id 1. New in this revision: a reader that predates it refuses the block at this id
/// (the format definition §5.2) rather than mis-decoding it.
pub const FILTER_BCJ3: u8 = filters::FILTER_BCJ3;

/// The reversible text transform ([`crate::textdict`]): frequent words become short codes,
/// the dictionary travels inside the block, and the digit and space folds ride on top of it.
///
/// It is the one id in this file that does not come from `filters.rs`, because
/// `filters::FILTER_WORDS`/`FILTER_UP`/`FILTER_PREV` are the *payload-internal* numbering
/// (2 = delta2, 3 = delta4, 4 = the LZ lanes' word stream), which disagrees with the
/// container's at 2..5. Id 11 is the container replay filter's (the deflate re-coder), so
/// this one takes the next free id.
///
/// Unlike every id before it, filter 12 **changes the length of the block**: the transformed
/// stream is shorter than the block by construction, so the codec's output length cannot be
/// derived from `raw_len` the way ids 7 and 8 derive theirs. That is what
/// `format::BLOCK_FLAG_TRANSFORM_LEN` (1.12) is for: the transformed length travels in front
/// of the codec payload as a varint, inside the block, and the reader hands it to the codec
/// as the length to produce (`the format definition` §5.2.1).
pub const FILTER_TEXT: u8 = 12;

/// The same transform plus a per-column decimal delta (`filters::FILTER_COLUMN_DELTA`).
/// Its payload is `raw_len + COLUMN_DELTA_HEADER`, fixed for the same reason id 7's is:
/// the block header only carries `raw_len`, so the filter layer must be able to derive
/// the coded length from the id alone.
pub const FILTER_COLUMN_DELTA: u8 = filters::FILTER_COLUMN_DELTA;

/// The container replay: filter **11**, `the format definition` §5.2. Every deflate stream in the block (a
/// zip member, a PNG's IDAT runs, a gzip body) and every GIF's LZW code stream is restated as
/// its symbols and pixels inside one container (`crate::replay`), so the codec sees what the
/// entropy stage behind it already spent instead of the bytes it spent.
///
/// **The one filter whose payload is a container of its own length**, which is why it is the
/// flag `format::BLOCK_FLAG_TRANSFORM_LEN` exists for: `raw_len` is the length the filter hands
/// *back*, and the container is 1.16x a mixed media file, so the codec's output length cannot
/// be derived from the block header the way ids 7 and 8 derive theirs. The flag carries the
/// coded length and is gated on `features::DEFLATE` (minor 12), which is what a reader that
/// predates this id refuses at the header instead of calling a sound archive corrupt.
///
/// It is offered by a *vote*, not by a detector: `ultra` codes the block raw and replayed and
/// keeps this id only where the shipped payload is strictly smaller. A filter whose transform
/// expands - and this one always expands - can only be justified by the measurement of what
/// the codec does with it, so there is no other rule that would do.
pub const FILTER_REPLAY: u8 = 11;

/// Highest filter id `the format definition` §5.2 defines. Anything above it is damage or a hostile
/// archive, not a filter from a newer build - the same argument as `CODEC_MAX`. Note this
/// is the bound a header is *checked* against, not the set this build inverts: ids 3, 4
/// and 5 are inside it, are never emitted, and `decode_with_dict` refuses them as
/// unsupported, which is what §5.2 asks of a filter this build cannot reproduce.
///
/// Ids 0..=12 are all named in this build now that 11 is `FILTER_REPLAY`, so the bound
/// itself does not move: 12 stays the highest id §5.2 defines and every gap below it is a
/// reserved id rather than an undefined one, which is exactly what §5.2's table says.
pub const FILTER_MAX: u8 = FILTER_TEXT;

/// Per mille of sampled 24-byte runs a block must share with the previous block
/// before the (expensive) sample encode is even tried. Measured long-match
/// coverage: versioned snapshots 371, JSON chunks 251, media 0-225, Silesia
/// 45-163, a source tree 47, enwik8 18. Matches inside the block's own window are
/// already free, so only a tenth of the sampled runs crossing the boundary is
/// worth a second opinion; below that the block stays independent.
pub const HISTORY_MIN_COVERAGE_PM: u32 = 100;

/// Per mille of block-scale probes that must repeat before a block is refused the store
/// path. Measured: 0 on the first 8 MiB of every benchmark corpus and on `random`, 937 on
/// a block that is one 256 KiB random chunk repeated 16 times. The two populations are
/// three orders of magnitude apart, so the exact value is not load-bearing.
const REPEAT_PM: u32 = 50;

/// Per mille at which a block that looks incompressible on its own is still
/// coded against its history. A copied chunk is random to the entropy probe and
/// free to the LZ lane; without this, the probe would store it and throw the
/// match away.
pub const HISTORY_STRONG_PM: u32 = 300;

/// The eight compression presets.
///
/// Variant names are the profiles' original internal identifiers and are kept
/// for source compatibility. The public preset names are returned by
/// [`Profile::name`] and accepted by [`Profile::from_name`]: `Fast` is
/// "extra fast", `FastPlus` is "fast", `MidFast` is "medium", `Mid` is "high",
/// `Max` is "extra high" and `Ultra` is "max".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// The cheapest path in the crate, and the only profile that asks for nothing
    /// but speed: the token lane with one hash probe per position, no entropy
    /// stage, no filter, no word transform, no CM, no LZ parse, no history.
    ///
    /// `fast` is *not* this. It runs a 32-step chain, the one-step lazy parse and
    /// the order-1 rANS stage (methods 12-14), and rANS is the single largest item
    /// in its pack time. `fastest` writes the raw token stream instead: codec 1
    /// methods 3/4 are a plain LZ4-class token stream with a declared decoder
    /// memory and **no entropy stage** (§5.1.1), which a reader already decodes
    /// with no model to rebuild. So the payload needs no new method byte, no new
    /// feature bit and no format bump: every block is a payload this build's
    /// reader - and every reader since 1.0 - already reads.
    ///
    /// The ratio is whatever one probe at depth 1 buys, which is why the profile is
    /// called `fastest` and not `fast`: it is a speed profile, and its contract is
    /// the two throughput columns, not the size column. `-l 0..3` still names
    /// `fast`; nothing here changes another profile's bytes.
    Fastest,
    /// Store, or the token lane. For backups of already-compressed data and for
    /// the fastest interactive use.
    Fast,
    /// The speed band between `fast` and `balanced`: `balanced`'s LZ lane, coder,
    /// filters and geometry, with a cheap one-step-lazy hash-chain parse instead of the
    /// price-weighted DP.
    ///
    /// It exists because the preset ladder skipped the band the mainstream tools
    /// occupy: `brotli -6` is 4.472 at 36.15 MB/s and `bzip2 -9` 4.463 at 16.83, and
    /// until an earlier sweep no CAT point was both smaller and faster than either. The lane is
    /// priced rather than tuned - the earlier notes §3 has both arms: the parse is
    /// 5.2527 at 12.14 MB/s against 4.6948 at 37.90 MB/s for the chain walk (the parse
    /// *is* this profile's pack time), the word transform's second coder pass is 1.30 %
    /// of bytes for 8.6 % of wall (0.15×, so the round's 2× rule refuses it and this
    /// profile does not take that pass), and the chain depth is free - 4, 8, 16 and 32
    /// nodes all produce the same archive on all nine corpora.
    ///
    /// **No format change.** The payload is codec 2, method 1/3, exactly the bytes
    /// `balanced` writes: the parse is encoder-only and the coder states its own
    /// `params_byte`, so every build since 1.0 reads a `fastplus` archive, and the only
    /// thing a reader can observe is the smaller size.
    FastPlus,
    /// Fast lane vs LZ, smaller wins. The default.
    Balanced,
    /// LZ vs context mixing, smaller wins, CM only where it pays.
    Max,
    /// The densest point: every candidate the crate has, and the smallest payload wins.
    ///
    /// [`Profile::Max`]'s geometry plus three things `max` does not buy: a 2^27 CM counter
    /// table instead of 2^26, the CM trial on every block rather than only below 4 MiB,
    /// and the PAQ-class lane - 2^29 tables - as one more candidate on any block of 4 MiB
    /// or more, run *concurrently* with the LZ/CM ladder because the geometry gives one
    /// block per worker at these sizes. On text it also asks both CM counter schemes (V11
    /// and the pair-counter V20) instead of trusting the `digit_pct` gate, which its own
    /// measurements do not support: that alone is 1.69 % on logs and 0.87 % on csv.
    ///
    /// Nothing here can make an archive larger than `max` makes it - every addition is a
    /// candidate compared by size, or a path `max` already had - so the profile's contract
    /// is "the smallest archive this build can produce", and its price is time: two to
    /// three model passes per block, and 1 GiB of tables for the PAQ candidate. Measured
    /// at ultra, an earlier sweep (the measurement log 48): smallfiles 7.4489 -> 7.7430, logs
    /// 14.7181 -> 14.9678, enwik8 pro rata 4.6444 -> 4.7071, csv 9.1902 -> 9.2712,
    /// versioned 84.3383 -> 84.8094, with json, silesia, binaries and canterbury unchanged
    /// because there every extra candidate lost.
    Ultra,
    /// `mid`'s lane and model ladder, paying only for the candidates that can win.
    ///
    /// Three things move against `mid`, each priced on the nine-corpora pool before it
    /// was built (the earlier notes §8):
    ///
    /// * **the pool plan charges one pair slot, not `pair + plain`.** `mid`'s effort is
    ///   pinned to 1 by `mid_effort_hook`, so the second slot has been reserving memory
    ///   for a pass the profile never runs - 768 MiB per block against the 512 MiB a
    ///   pair lane holds - and that held `mid` to 5 blocks in flight on a 24-thread box.
    ///   Measured with `CAT_MID_CMN=1` (the same charge removed the crude way):
    ///   **byte-identical archives on all nine corpora**, 1.94 -> 2.64 MB/s pooled.
    /// * **a 2^23 CM counter cap** instead of 2^26. The payload carries its own
    ///   `mem_bits`, so this is encoder-side only: a `midfast` archive decodes with every
    ///   build that can read `mid`, and `catzip info` shows the same codec, method and
    ///   features. Measured cost on the pool: 6.3348 -> 6.1031 (-3.66 %) for 1.94 -> 2.94.
    /// * **no fast token-lane pass.** This is the C2 argument an earlier sweep shipped for
    ///   `balanced` (`fast_lane = profile != Balanced`): the token lane wins no block at
    ///   `mid` either, so the pass is cost without a decision. Measured: identical bytes
    ///   on all nine corpora.
    ///
    /// The result is the band between `balanced` (5.253 @ 13.4) and `mid` (6.335 @ 2.69)
    /// that the mainstream tools occupy, with `mid`'s model doing the work.
    MidFast,
    /// The same lane and model ladder as [`Profile::Max`] on 8 MiB blocks.
    ///
    /// `Max` resets the model per block, so its 32 MiB geometry gives a 200 MB
    /// corpus 7 blocks and a 56 MB tree 2 blocks - fewer than the thread pool, and
    /// the CM is memory-latency bound, so the spare cores cannot help. Measured on
    /// silesia: 32 MiB 4.667 at 2.3 MB/s, 8 MiB **4.609 at 3.3 MB/s** (-1.2 % ratio
    /// for 1.43x the speed); on `tree`: 5.546 at 0.80 MB/s, 5.517 at 2.42 MB/s and
    /// 5.454 at 3.47 MB/s with 4 MiB. `Mid` is the point that buys the speed back
    /// without giving up the ratio-focused `Max`.
    Mid,
}

impl Profile {
    /// The preset's public name: what `--profile` takes and what the CLI, the
    /// window and the website print.
    ///
    /// These names are a user-facing ladder, not the enum's original identifiers.
    /// The eight profiles keep their old behaviour; only what they are called
    /// changed, so `fast` is now the band that used to be `fastplus`, `max` is
    /// the densest point that used to be `ultra`, and so on.
    pub fn name(self) -> &'static str {
        match self {
            Profile::Fastest => "fastest",
            Profile::Fast => "extra fast",
            Profile::FastPlus => "fast",
            Profile::Balanced => "balanced",
            Profile::MidFast => "medium",
            Profile::Mid => "high",
            Profile::Max => "extra high",
            Profile::Ultra => "max",
        }
    }

    /// Parse a preset name from the command line.
    ///
    /// The canonical names are [`Profile::name`]. Spaces, hyphens and underscores
    /// are interchangeable, so `extra fast`, `extra-fast` and `extra_fast` all
    /// name the same preset, and case is ignored. The four old identifiers that
    /// do not collide with a new name (`fastplus`, `midfast`, `mid`, `ultra`)
    /// remain accepted as aliases for the same profiles; the old `fast` and
    /// `max` cannot be aliases because those words now name different presets.
    pub fn from_name(s: &str) -> Option<Profile> {
        let key = s
            .split(|c: char| c.is_whitespace() || c == '-' || c == '_')
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        match key.as_str() {
            "fastest" => Some(Profile::Fastest),
            "extra fast" => Some(Profile::Fast),
            "fast" => Some(Profile::FastPlus),
            "balanced" => Some(Profile::Balanced),
            "medium" => Some(Profile::MidFast),
            "high" => Some(Profile::Mid),
            "extra high" => Some(Profile::Max),
            "max" => Some(Profile::Ultra),
            // Legacy spellings that cannot be confused with a new name.
            "fastplus" => Some(Profile::FastPlus),
            "midfast" => Some(Profile::MidFast),
            "mid" => Some(Profile::Mid),
            "ultra" => Some(Profile::Ultra),
            _ => None,
        }
    }

    pub fn block_size(self) -> usize {
        match self {
            // 1 MiB, and an earlier sweep measured both directions of it (paired, interleaved,
            // -T 24, control arm same-binary/same-lane: an earlier benchmark,
            // instrument an earlier benchmark).
            //
            // Against the 256 KiB this profile shipped with, in the *same* binary:
            //
            // | corpus | pack | extract | archive bytes |
            // |---|---:|---:|---:|
            // | json | **+22.9 %** | **+11.6 %** | -0.94 % |
            // | binaries | **+19.1 %** | +1.1 % | -0.54 % |
            // | tree | +8.6 % | +3.1 % | -0.82 % |
            // | smallfiles | +3.9 % | **+9.2 %** | -0.88 % |
            //
            // Both columns are positive on every corpus, which is why this is a constant
            // and not a trade: a block is the unit of *both* directions, and the token
            // lane's history window is a block, so the bigger block also finds more
            // matches (`json` 10,469,350 -> 10,371,241 B). 512 KiB is the runner-up: it
            // loses to 1 MiB on pack everywhere, and it wins the extract column on `json`
            // (+14.7 against +11.6) and `binaries` (+2.7 against +1.1) while losing it on
            // `smallfiles` (-1.5 against +9.2) and `tree` (-0.5 against +3.1), so it is
            // the same profile with less of the pack lead. 2 MiB is another +2.0 % of pack
            // on `json` and +1.2 % of extract on `binaries`, and loses both on `smallfiles`
            // (-4.6 % / -7.3 %), where 10 blocks no longer fill a 24-wide pool.
            //
            // The note here used to say the opposite - 256 KiB, because a block is the unit
            // of parallelism and a small corpus would starve the pool. That is true of the
            // *codec's* own time and false of a many-member corpus, where 99.7 % of an
            // extraction is per-member filesystem latency and the pool is idle either way
            // (a `CAT_EXTRACT_PROF` build, `smallfiles` at -T 24: 2,973 ms of thread time
            // in the per-member create/stat path against 63 ms in the token loop). What a
            // small block costs there is *barriers*, not parallelism.
            //
            // A corpus too small to fill the pool keeps a smaller block:
            // `thread_sized_block` floors this profile at 256 KiB (`writer.rs`,
            // `speed_floor`), so `canterbury` (2.8 MB) still plans its 11 blocks and its
            // pack does not move, while anything of 24 MiB or more gets the full 1 MiB.
            Profile::Fastest => 1 << 20,
            // 2 MiB keeps every block decodable at once on a small machine and
            // bounds the CM tables; CAT measured 4 MiB as its default and 64 MiB
            // as dedupe-hostile, so the profiles bracket that range.
            //
            // 1 MiB, and an earlier sweep is why. Moving this to 2 MiB looked like a free
            // win on the corpora it was tried on - enwik8 -0.33 %, json -0.37 %,
            // tree -0.38 %, because half as many blocks is half as many LZ table
            // resets - and it was shipped on that evidence. A later sweep across the
            // whole set, including the 262 MB `media` corpus, showed the mistake:
            // `media` pays **+3.80 %**, and by bytes that swamps everything else
            // (+2.14 % over the set). The mechanism is the chooser, not the match
            // finder: `media` is mixed compressible/compressible-looking data, and a
            // 1 MiB block lets each region be decided on its own while a 2 MiB block
            // forces one verdict on a mixed block. Reverted (the measurement log §2.29).
            Profile::Fast => 1 << 20,
            // 8 MiB, not 4 (an earlier sweep). A sweep of 4/6/8 MiB at `balanced` across all
            // eleven single-framing corpora puts 8 MiB at **-3.44 %** of total bytes
            // (media -3.08 %, silesia -4.83 %, versioned -15.37 %, enwik8 -2.36 %,
            // tree -2.31 %, binaries -1.69 %), for +31 % to +91 % of pack time
            // (media 13.4 -> 18.9 s, silesia 12.8 -> 21.5 s, enwik8 11.3 -> 14.7 s,
            // tree 2.6 -> 4.9 s) and extraction that is equal or slightly faster
            // (media 1067 -> 943 ms). The middle of the curve is not usable: 6 MiB is
            // 352.7 MB on that set against 315.9 at 4 MiB and 305.0 at 8 MiB, because
            // the CM trial gate is 4 MiB and the parse changes class between them - the
            // ladder is a threshold, not a slope, so it is stepped at 8.
            // `fast` stays the speed profile and `-b 4M` restores the old geometry.
            //
            // `fastplus` takes `balanced`'s figure because it is `balanced`'s lane: this
            // constant is a cap the writer's thread-sized planner works under, and the
            // round-36 arm was measured through `-p balanced`, i.e. under that planner.
            // Any other number here would move the lane and the measurement with it.
            Profile::Balanced | Profile::FastPlus => 8 << 20,
            // Max keeps 32 MiB as its documented ceiling, but the writer's speed
            // floor holds it at 8 MiB in practice, and a twelve-corpus sweep says
            // that is right: 16 MiB and 32 MiB both win on homogeneous data (enwik8
            // -1.75 % / -2.98 %, smallfiles -2.47 % / -12.04 %) and both lose far
            // more on the corpora that carry a copy of themselves a few megabytes
            // later (versioned +47.3 % / +27.2 %, logs -0.5 % / +17.2 %). No single
            // constant beats 8 MiB across the set, so the floor stays; see
            // the measurement log §2.20 for the whole table.
            Profile::Max => 32 << 20,
            // See `Profile::Mid`: eight megabytes is where the block count overtakes
            // the thread pool on every corpus above 100 MB while the model reset
            // still costs about a percent. `midfast` is the same geometry on purpose -
            // its point is the model's cost, not the block's.
            Profile::Mid | Profile::MidFast => 8 << 20,
            // The format's maximum. `ultra` does not care about the pool: a bigger block
            // is one less model reset, and at 2^30 tables the model is nowhere near warm
            // after 32 MiB. `max` keeps 32 MiB because its promise includes the pool.
            Profile::Ultra => 64 << 20,
        }
    }
}

/// What the chooser decided, and why (the reason is kept for `catzip info` and for
/// the benchmark's accounting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    StoredIncompressible,
    StoredTiny,
    FastWon,
    LzWon,
    CmWon,
    PqWon,
    ForcedStore,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::StoredIncompressible => "store:incompressible",
            Reason::StoredTiny => "store:tiny",
            Reason::FastWon => "fast",
            Reason::LzWon => "lz",
            Reason::CmWon => "cm",
            Reason::PqWon => "pq",
            Reason::ForcedStore => "store:forced",
        }
    }
}

/// One encoded block: what the header must record plus the payload bytes.
pub struct Encoded {
    pub codec: u8,
    pub filter: u8,
    /// The coded payload. **Empty when `codec == CODEC_STORE`**: a stored block's payload
    /// is the block's own bytes, so it is handed over as a borrow instead of a copy of a
    /// buffer the writer already owns. [`Encoded::stored_bytes`] is the only reader.
    pub payload: Vec<u8>,
    pub reason: Reason,
    /// The payload references the previous block as a dictionary (LZ method 5).
    /// The block header carries the same fact; this is how the writer learns it.
    pub history: bool,
    /// The payload's dictionary is the *archive's first block* rather than the previous
    /// one (`BLOCK_FLAG_DICT_ANCHOR`). Implies `history`. A block can only name one
    /// dictionary, so this follows whichever candidate won - except that `ultra` is only
    /// ever handed the anchor, so there the profile decides it for every lane.
    pub anchor: bool,
}

impl Encoded {
    /// A stored block. `data` is not copied: `stored_bytes` returns the caller's own
    /// buffer for it. The old form allocated and memcpy'd a whole block - 1 MiB per block
    /// at `fast`, 8 MiB at `balanced` - and then handed it to a writer that had the block
    /// in hand already (the earlier notes 8.2.10).
    pub fn stored(_data: &[u8], reason: Reason) -> Self {
        Encoded {
            codec: CODEC_STORE,
            filter: FILTER_NONE,
            payload: Vec::new(),
            reason,
            history: false,
            anchor: false,
        }
    }

    /// The bytes the container must write for this block.
    ///
    /// A stored block's payload *is* the block, so the caller's `raw` buffer is the
    /// answer and no copy was made. Every other codec owns its payload.
    pub fn stored_bytes<'a>(&'a self, raw: &'a [u8]) -> &'a [u8] {
        if self.codec == CODEC_STORE {
            raw
        } else {
            &self.payload
        }
    }

    /// Bytes this block's record carries, which is what an archive saves or pays: the coded
    /// payload, or the block itself when the codec is `CODEC_STORE` - a stored `Encoded`
    /// keeps no payload at all (`stored_bytes` hands back `raw`), so `payload.len()` is zero
    /// for it and comparing that against a coded arm would call the *largest* form the
    /// smallest. Every filter vote compares this number and nothing else.
    pub fn shipped_len(&self, raw: &[u8]) -> usize {
        self.stored_bytes(raw).len()
    }
}

/// Byte entropy on a sample, in bits per byte scaled by 256 (8 bits = 2048).
pub fn entropy_q8(sample: &[u8]) -> u32 {
    let mut hist = [0u32; 256];
    for &b in sample {
        hist[b as usize] += 1;
    }
    let n = sample.len() as f64;
    if n == 0.0 {
        return 0;
    }
    let mut h = 0.0f64;
    for &c in hist.iter() {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    (h * 256.0) as u32
}

/// Sample up to `n` bytes spread over the block, so a small text header in front
/// of binary data does not decide the block.
fn sample<'a>(data: &'a [u8], n: usize) -> Vec<u8> {
    if data.len() <= n {
        return data.to_vec();
    }
    let stride = data.len() / n;
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while i < data.len() && out.len() < n {
        out.push(data[i]);
        i += stride;
    }
    out
}

/// Per mille of block-wide 1 KiB probes that repeat an earlier probe.
///
/// Order-0 entropy answers "is this a uniform draw from the byte alphabet", which is the
/// wrong question for the one shape that matters here: a block that is *one incompressible
/// region repeated*. A 256 KiB random chunk copied sixteen times has a perfectly uniform
/// byte histogram - 8.0 bits, the highest possible - and is 16:1 compressible, and the
/// entropy probe therefore stored it at 1.0000 while the LZ lane would have found the
/// match. This asks the question the LZ lane actually asks: do the same bytes recur at
/// block scale?
///
/// The probes are contiguous 1 KiB windows, which is what makes two probes comparable,
/// and the stride is a power of two so a power-of-two period (a repeated sector, a
/// repeated chunk) lands on the same probes every time instead of drifting out of phase.
fn duplicate_probe_pm(data: &[u8]) -> u32 {
    const PROBE: usize = 1 << 10;
    const PROBES: usize = 64;
    if data.len() < PROBE * 8 {
        return 0;
    }
    let n = PROBES.min(data.len() / PROBE);
    let mut stride = (data.len() / n).max(PROBE);
    stride = 1usize << (usize::BITS - 1 - stride.leading_zeros());
    let mut hashes = Vec::with_capacity(n);
    let mut i = 0;
    while i + PROBE <= data.len() && hashes.len() < n {
        hashes.push(xxh64(&data[i..i + PROBE]));
        i += stride;
    }
    if hashes.len() < 2 {
        return 0;
    }
    hashes.sort_unstable();
    let mut dup = 0usize;
    for w in hashes.windows(2) {
        if w[0] == w[1] {
            dup += 1;
        }
    }
    (dup * 1000 / hashes.len()) as u32
}

/// True when a store is almost certainly the right answer. The thresholds come
/// from the entropy gate (7.95 bits) and the probe: both avoided the encoder
/// on media/random and paid only ~1e-5 overhead.
///
/// The entropy test is the cheap first half and still decides everything it decided
/// before. It is only *confirmed* by [`duplicate_probe_pm`], because entropy alone cannot
/// see a block that is a repeated incompressible region. The confirmation can only turn a
/// store into a code attempt, and every attempt is compared by size against the raw block,
/// so it can never make an archive larger - the only direction this gate may move.
pub fn looks_incompressible(data: &[u8]) -> bool {
    if data.len() < 256 {
        return false;
    }
    let s = sample(data, 1 << 16);
    if entropy_q8(&s) < (7.95 * 256.0) as u32 {
        return false;
    }
    duplicate_probe_pm(data) < REPEAT_PM
}

/// Does this block look like machine code? Container magic, or call density.
///
/// Header sniff catches the first block of an executable; continuation blocks are
/// recognised by call density (0xE8/0xE9). On the benchmark's binaries a 12-permille
/// threshold catches cargo 17/20, python314 27, shell32 18/17 and the 14-permille
/// DLLs, while text sits at 1-3 and random data at ~7.8.
///
/// This is the *content* judgement and it is deliberately separate from the BCJ
/// **gain gate** (`apply_filter`), which is a measurement on a 256 KiB sample. They
/// answer different questions - "is this code" vs "does the transform pay on this
/// sample" - and a block can be code while the sample says the transform does not
/// shrink it. Fusing the two cost the ratio lane a CM trial on exactly those blocks
/// (see [`cm_trial_admitted`]).
pub fn looks_executable(data: &[u8]) -> bool {
    data.len() >= 4096
        && (filters::sniff_executable(data)
            || filters::call_density_per_mille(&data[..data.len().min(64 << 10)]) >= 12)
}

/// Choose a filter for this block. Filters are only ever applied to the LZ lane;
/// CM is measured to lose with the word/columnar transforms in front of it
/// (+0.70 % word, +7 % columnar on `nci`).
pub fn choose_filter(data: &[u8]) -> u8 {
    if looks_executable(data) {
        return FILTER_BCJ;
    }
    // The CSV columnar transform is implemented and measured, but it does not pay
    // on this container's blocks: on the benchmark's 2.5 MB numeric exports the
    // fast lane grew 825,759 -> 871,833 bytes, so the gain gate in `apply_filter`
    // rejected it on every block. It stays behind the gate (and out of the
    // chooser) until a delta-coded column format earns its way in. See
    // the report, "negative results".
    FILTER_NONE
}

/// Does the record transform pay on this block? The design requires a measured
/// gain, not a detector's guess: a 256 KiB sample is encoded by the fast lane
/// both ways, and the transform is kept only if it is at least 2 % smaller.
fn records_gain_ok(raw: &[u8], transformed: &[u8]) -> bool {
    let n = raw.len().min(256 * 1024);
    let a = fast::encode_block(&raw[..n], &fast::FastParams::fast());
    let m = transformed.len().min(n + n / 4 + 64).min(transformed.len());
    let b = fast::encode_block(&transformed[..m], &fast::FastParams::fast());
    // Compare per input byte: the transformed prefix covers a different number of
    // records, so scale by the byte counts.
    (b.len() as f64 / m as f64) < 0.98 * (a.len() as f64 / n as f64)
}

/// Does the columnar transform pay on this block? It is a length-preserving
/// permutation, so the two samples are compared directly. The margin is small
/// because the transform is cheap and its losses on a mis-detected block are
/// bounded by the same 2 %: on the benchmark's numeric export the fast lane goes
/// 6,147,770 -> 5,338,648 bytes (-13.2 %) and `balanced` 3,801,842 -> 2,913,436
/// (-23.4 %) on the transposed file, so a block that clears 2 % is far from the
/// break-even case.
fn column_gain_ok(raw: &[u8], transformed: &[u8]) -> bool {
    // The trial has to run on the *whole block*. A transposed table wins through
    // long-range repetition - a column repeats its values hundreds of rows apart - so
    // any window smaller than the block sees the transposition's cost without its
    // benefit: four 16 KiB windows over the benchmark's csv favour the raw block by
    // 12.9 % (25,169 -> 28,314 bytes) while the whole 2 MiB block is 21 % smaller
    // transposed. Two fast-lane passes over a 1-2 MiB block cost single-digit
    // milliseconds and only run on blocks the sniff already called a table.
    let a = fast::encode_block(raw, &fast::FastParams::fast()).len();
    let b = fast::encode_block(transformed, &fast::FastParams::fast()).len();
    b * 100 < a * 98
}

/// Cheap "this looks like a delimited table" test, run once per block on the LZ
/// lanes that can afford neither a full encode probe nor a wasted transform. A
/// text or binary block has no stable comma count per line, so it fails here and
/// never reaches the trial.
fn tabular_sniff(data: &[u8]) -> bool {
    if data.len() < 4096 {
        return false;
    }
    let head = &data[..data.len().min(64 << 10)];
    // A block boundary lands in the middle of a row, so the first fragment says nothing:
    // its comma count is whatever the cut left behind. The mode of the following lines
    // is the schema.
    let mut hist = [0u32; 64];
    let mut lines = 0u32;
    let mut first = true;
    for line in head.split(|&b| b == b'\n') {
        if first {
            first = false;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let c = line.iter().filter(|&&b| b == b',').count();
        if c < 64 {
            hist[c] += 1;
        }
        lines += 1;
        if lines >= 512 {
            break;
        }
    }
    if lines < 64 {
        return false;
    }
    let mode = hist.iter().copied().max().unwrap_or(0);
    let ncol = hist.iter().position(|&n| n == mode).unwrap_or(0);
    ncol >= 1 && mode * 10 >= lines * 9
}

/// Which column transform, if either, wins on this block - and the payload that proves it.
///
/// The arbitration **is** the payload. Each form is coded exactly once, with the caller's
/// own [`fast::FastParams`], and the smaller of the two ships: the raw block, and the one
/// transform [`column_trial_admitted`]'s sample voted for - the delta when some column is
/// monotone, the plain transpose when none is. The winner is handed back already coded, so
/// a filtered block is coded twice in total instead of being priced twice and then coded
/// again.
///
/// The criterion is the *shipped* form against the raw block. It used to be a 2 % margin
/// on the plain transpose, which is not the form id 8 ships, and each extra candidate was
/// another whole-block encode: on `versioned` at `fast` the four passes this replaces were
/// 4.25 MiB of coding for every 1 MiB block (the earlier notes).
///
/// [`column_trial_admitted`] runs first and costs one 64 KiB window: a block whose sample
/// says the trial cannot pay must not pay for it.
fn column_choice(data: &[u8], fp: &fast::FastParams) -> Option<(u8, Vec<u8>, Vec<u8>)> {
    if !column_trial_admitted(data) {
        return None;
    }
    // The raw block is the baseline, and it is coded once: it is what the block would ship
    // as if neither transform were applied.
    let raw = fast::encode_block(data, fp);
    // The delta is offered only where a column of this block is worth it, one column at a
    // time: the mask is the decision, so a table whose columns are all random never reaches
    // the encoder at all.
    let mask = column_delta_mask(data);
    // The plain transpose is always a candidate. On `csv` it is the one that wins by 21 %
    // while the delta loses to the raw block, and a chooser that only tried the form the
    // sample favoured grew that corpus by 189 013 B - the sample votes, the payload decides.
    let mut best: Option<(u8, Vec<u8>, Vec<u8>)> = None;
    if let Some(plain) = filters::column_encode(data) {
        // Self-verify: the inverse must reproduce the block, or the filter is not used.
        if filters::column_decode(&plain)
            .map(|b| b == data)
            .unwrap_or(false)
        {
            let coded = fast::encode_block(&plain, fp);
            if coded.len() < raw.len() {
                best = Some((FILTER_COLUMN, plain, coded));
            }
        }
    }
    if mask != 0 {
        if let Some(delta) = filters::column_delta_encode(data, mask) {
            // Same rule for this form: its own inverse, or it does not exist.
            if filters::column_delta_decode(&delta)
                .map(|b| b == data)
                .unwrap_or(false)
            {
                let coded = fast::encode_block(&delta, fp);
                // Strictly smaller, against the raw block or against the plain form: id 8's
                // payload is id 7's bytes plus the eight-byte mask, so a tie is a loss.
                let wins = match &best {
                    Some((_, _, other)) => coded.len() < other.len(),
                    None => coded.len() < raw.len(),
                };
                if wins {
                    best = Some((FILTER_COLUMN_DELTA, delta, coded));
                }
            }
        }
    }
    best
}

/// The two-form arbitration `balanced` still uses: price the plain transpose and the delta
/// against the raw block with the 2 % margins, then hand back the transform.
///
/// `balanced` codes the block with the LZ lane, so the fast-lane prices here are a proxy,
/// not the payload that ships, and the margins are what keeps that proxy honest. Measured
/// at `balanced` on the ten corpora, the payload-exact rule below moved `versioned` *up* by
/// 674 B: a form the fast lane likes by a hair is not one LZ likes, so this path keeps the
/// rule it was tuned on.
fn column_choice_margins(data: &[u8]) -> Option<(u8, Vec<u8>)> {
    if !column_trial_admitted(data) {
        return None;
    }
    let plain = filters::column_encode(data)?;
    // Self-verify: the inverse must reproduce the block, or the filter is not used at all.
    if filters::column_decode(&plain)? != data {
        return None;
    }
    let raw_n = fast::encode_block(data, &fast::FastParams::fast()).len();
    let plain_n = fast::encode_block(&plain, &fast::FastParams::fast()).len();
    // The plain transpose keeps its own 2 % gate against the raw block, but losing it is
    // no longer the end of the decision: on a table whose columns are each a run (a
    // timestamp series, a counter, a tick) the transpose alone can *lose* to the raw block
    // while the delta over it wins by two orders of magnitude. Bailing out here recorded
    // such a block unfiltered - 520 KB of `date,x` rows priced at 78,182 B where the delta
    // form is 2,121 B - because id 8 was only ever offered to a table id 7 had already
    // accepted. Each form is now gated on its own price, and the *raw* block is the
    // baseline for both.
    let plain_ok = plain_n * 100 < raw_n * 98;
    // The delta is offered only where a column of this block is worth it, one column at a
    // time: the mask is the decision, so a table whose columns are all random never reaches
    // the encoder at all.
    let mask = column_delta_mask(data);
    if mask != 0 {
        if let Some(delta) = filters::column_delta_encode(data, mask) {
            // Same rule for the second form: its own inverse, or it does not exist.
            if filters::column_delta_decode(&delta)
                .map(|b| b == data)
                .unwrap_or(false)
            {
                let delta_n = fast::encode_block(&delta, &fast::FastParams::fast()).len();
                // When the plain form is also viable the delta has to be *strictly*
                // smaller: its payload carries the same bytes plus eight more (the column
                // mask), so a tie is a loss. Otherwise it only has to clear the gate id 7
                // answers to, so a transform that does not pay is still never recorded.
                let wins = if plain_ok {
                    delta_n < plain_n
                } else {
                    delta_n * 100 < raw_n * 98
                };
                if wins {
                    return Some((FILTER_COLUMN_DELTA, delta));
                }
            }
        }
    }
    if plain_ok {
        Some((FILTER_COLUMN, plain))
    } else {
        None
    }
}

/// Does a 64 KiB sample say the column trial is worth the whole block?
///
/// `column_choice` used to open with a whole-block transposition, a whole-block
/// self-verify and two whole-block fast-lane passes, and only then ask whether the
/// transform paid. On a CSV whose schema is four commas on every line the answer is *no*
/// on every block, so `versioned`/`fast` paid four full passes per block for a filter that
/// never fired - 34.7 % of that profile's wall clock.
///
/// The sample is asked exactly what the block will be asked. First, would any column take
/// the decimal delta: the same 16 KiB per column and the same 5 % margin as
/// [`column_delta_mask`], which is the one question a window this size answers reliably,
/// because monotonicity is a local property. Second, and only if nothing is monotone, is
/// the plain transpose at least not *clearly* worse than the raw block on the same window?
/// That second question is deliberately loose. A 64 KiB window cannot see the long-range
/// repetition a 1-2 MiB transposed table wins on - [`column_gain_ok`] measured four 16 KiB
/// windows favouring the raw block by 12.9 % while the whole block transposed is 21 %
/// smaller - so the sample may only reject a block the transpose already loses on by 5 %
/// *at that scale*. A block the sample rejects runs no whole-block pass at all.
fn column_trial_admitted(data: &[u8]) -> bool {
    /// One window, so a wide table still gives each column a usable 16 KiB.
    const SAMPLE: usize = 64 << 10;
    let head = &data[..data.len().min(SAMPLE)];
    if let Some(samples) = filters::column_delta_samples(head, 16 << 10) {
        for (_col, plain, delta) in samples {
            let a = fast::encode_block(&plain, &fast::FastParams::fast()).len();
            let b = fast::encode_block(&delta, &fast::FastParams::fast()).len();
            if b * 100 < a * 95 {
                return true;
            }
        }
    }
    let Some(transposed) = filters::column_encode(head) else {
        return false;
    };
    let raw_n = fast::encode_block(head, &fast::FastParams::fast()).len();
    let plain_n = fast::encode_block(&transposed, &fast::FastParams::fast()).len();
    plain_n * 100 < raw_n * 105
}

/// Which columns of this block are worth a decimal delta, one bit each.
///
/// The choice is **per column**, not per block. Taken once for the whole block it cost
/// `fast` 2.32 % on the csv corpus (3,563,341 -> 3,646,186 B): the mask covered every column
/// that *fits* the layout, and on that corpus that is `created_at` (monotone, the one column
/// the delta exists for) plus `id`, `amount_cents` and `score`, whose values are random, so
/// their deltas carry the same entropy as the values and the block paid the transform for
/// nothing.
///
/// Each column is priced on its own first 16 KiB, with the fast lane: a column is masked
/// only when the sample says the delta form is 5 % smaller there. `column_delta_samples`
/// has already dropped the columns that are not monotone in the sample, which is what keeps
/// a random column from winning one sample by luck. The whole block is never re-encoded - a
/// third full pass on a table block is exactly what the trial cannot afford at `fast`.
fn column_delta_mask(data: &[u8]) -> u64 {
    const SAMPLE_PER_COLUMN: usize = 16 << 10;
    let Some(samples) = filters::column_delta_samples(data, SAMPLE_PER_COLUMN) else {
        return 0;
    };
    let mut mask = 0u64;
    for (c, plain, delta) in samples {
        let a = fast::encode_block(&plain, &fast::FastParams::fast()).len();
        let b = fast::encode_block(&delta, &fast::FastParams::fast()).len();
        if b * 100 < a * 95 {
            mask |= 1 << c;
        }
    }
    mask
}

/// Apply filter 12 to a block: the text transform, self-verified.
///
/// There is deliberately **no size gate**: a transform that shrinks the stream is not the
/// only one that can shrink the payload. The digit fold moves every run of digits into a
/// stream of its own and writes a two-byte marker where each run stood, so it can make the
/// block *larger* (measured: 1,048,576 -> 1,060,615 B on one 1 MiB enwik8 slice, +1.15 %)
/// and still code 0.26-0.79 % smaller, because the text half keeps its contexts to itself.
/// A gate on the transform's own size would have refused exactly the pass that won. What
/// decides is the vote in [`encode_form`], which codes both forms and keeps the smaller
/// payload - the same machinery ids 1, 9 and 10 are decided by.
///
/// The self-verify is a decode of the whole block, a few hundred MB/s against the CM lane's
/// single digits: it costs nothing next to a lane pass, and it is what keeps a transform that
/// cannot reproduce the block out of an archive (`the format definition` §5.2, "never partially applied").
fn text_transform(data: &[u8]) -> Option<Vec<u8>> {
    let t = crate::textdict::encode(data, &crate::textdict::SHIPPED);
    if crate::textdict::decode(&t).as_deref() != Some(data) {
        return None;
    }
    Some(t)
}

/// Frame a payload of a filter that declared its transformed length: that length, then the
/// codec's stream.
///
/// The reader takes this varint (`format::BLOCK_FLAG_TRANSFORM_LEN`), asks the codec for
/// exactly the length it names, and inverts the filter over the result. The value is the
/// *transformed* length and not the payload's: the filter layer inverts what the codec
/// decoded, so a payload length here produces an archive that decodes to the wrong number of
/// bytes. Both sides go through this one helper's mirror image in the reader, so they cannot
/// disagree (`the measurement log` §140.6 - the first end-to-end run of id 12 had exactly that
/// defect, because the unit test had built the framing itself and agreed with the encoder).
///
/// Two ids use it and they use it for opposite reasons: id 12's transform is shorter than the
/// block (so `raw_len` over-states what the codec produces) and id 11's container is longer
/// (so `raw_len` under-states it). One field holds both because what it states is the codec's
/// output length, not a delta.
fn frame_transformed_payload(payload: Vec<u8>, transformed_len: usize) -> Vec<u8> {
    let mut p = Vec::with_capacity(payload.len() + 4);
    crate::varint::write_varint(&mut p, transformed_len as u64);
    p.extend_from_slice(&payload);
    p
}

/// Does a block that names this filter declare its transformed length in front of the payload
/// (`format::BLOCK_FLAG_TRANSFORM_LEN`)?
///
/// The writer reads it to set the flag and to find the codec's method byte behind the varint
/// (the two capability probes that decide `FAST_LZ4` and `FAST_SPLIT_CODED`), and the reader's
/// `declared_transform_len` is the other half of the same rule. One predicate, so a third
/// length-changing id cannot be taught to one of those three and forgotten in the others.
pub fn carries_transform_len(filter: u8) -> bool {
    matches!(filter, FILTER_REPLAY | FILTER_TEXT)
}

/// Apply a filter, returning the filtered bytes. `None` means "do not use it".
pub fn apply_filter(filter: u8, data: &[u8]) -> Option<Vec<u8>> {
    match filter {
        FILTER_NONE => Some(data.to_vec()),
        FILTER_BCJ => {
            let mut v = data.to_vec();
            filters::x86_bcj(&mut v, false);
            // Self-verify: the inverse must reproduce the block, or the filter is
            // not used at all.
            let mut back = v.clone();
            filters::x86_bcj(&mut back, true);
            if back != data {
                return None;
            }
            let n = data.len().min(256 * 1024);
            let a = fast::encode_block(&data[..n], &fast::FastParams::fast());
            let b = fast::encode_block(&v[..n], &fast::FastParams::fast());
            if b.len() >= a.len() {
                return None;
            }
            Some(v)
        }
        FILTER_BCJ2 => {
            let v = bcj2_transform(data)?;
            // Same gain gate as BCJ: the transform has to pay on a 256 KiB sample of the
            // *fast* lane before a block pays a model pass for it. Both ids are offered
            // side by side at `ultra`, where the larger vote is the CM payload itself.
            let n = data.len().min(256 * 1024);
            let a = fast::encode_block(&data[..n], &fast::FastParams::fast());
            let b = fast::encode_block(&v[..n], &fast::FastParams::fast());
            if b.len() >= a.len() {
                return None;
            }
            Some(v)
        }
        FILTER_BCJ3 => {
            // The same shape as id 9, against the same baseline (`data`, not id 9's
            // output): the three ids are candidates that `ultra` prices on the CM payload
            // itself, and this gate only says whether the transform is worth a model pass
            // at all.
            let v = bcj3_transform(data)?;
            let n = data.len().min(256 * 1024);
            let a = fast::encode_block(&data[..n], &fast::FastParams::fast());
            let b = fast::encode_block(&v[..n], &fast::FastParams::fast());
            if b.len() >= a.len() {
                return None;
            }
            Some(v)
        }
        FILTER_RECORDS => {
            let shape = records::detect(data)?;
            let t = records::encode(data, &shape)?;
            // Invert and compare: a transform that cannot reproduce the block is
            // discarded here, never discovered at extraction time.
            let back = records::decode(&t, data.len()).ok()?;
            if back != data {
                return None;
            }
            if !records_gain_ok(data, &t) {
                return None;
            }
            Some(t)
        }
        FILTER_COLUMN => {
            let t = filters::column_encode(data)?;
            if filters::column_decode(&t)? != data {
                return None;
            }
            if !column_gain_ok(data, &t) {
                return None;
            }
            Some(t)
        }
        // Id 12 is not chosen by `choose_filter`: it is offered only where the `ultra` vote
        // codes it, and `text_transform` is the one gate it has to pass. It is routed through
        // here anyway so the id has exactly one implementation on the encode side.
        FILTER_TEXT => text_transform(data),
        // The container replay (id 11). `crate::replay::apply` runs the inverse and compares
        // before it answers, so a container this build cannot put back together is refused
        // here and never discovered at extraction - the same contract ids 1, 9 and 10 keep.
        //
        // There is deliberately no gain gate of the shape ids 1/9/10 use: the container is
        // *larger* than the block (1.16x on `media`), so a fast-lane sample of the two forms
        // would reject it everywhere, and the point of the filter is that a model codes the
        // restated symbols better than the bytes they came from. What decides is the vote in
        // [`encode_form`], which measures the payload that actually ships.
        //
        // `None` covers both halves of the error discipline: a block with no container this
        // build understands (no zip, no PNG IDAT, no GIF - never guessed at) and one whose
        // container does not rebuild it.
        FILTER_REPLAY => crate::replay::apply(data),
        _ => None,
    }
}

/// Apply filter 9 to a block: the BCJ2 transform, self-verified.
///
/// The inverse is run once here and compared, exactly as `apply_filter` does for BCJ: a
/// transform that cannot reproduce the block must be refused at *encode* time, never
/// discovered at extraction (the format definition §5.2, "never partially applied").
pub fn bcj2_transform(data: &[u8]) -> Option<Vec<u8>> {
    let mut v = data.to_vec();
    filters::x86_bcj2(&mut v, false);
    let mut back = v.clone();
    filters::x86_bcj2(&mut back, true);
    if back != data {
        return None;
    }
    Some(v)
}

/// Apply filter 10 to a block: the BCJ3 transform, self-verified.
///
/// The same contract as [`bcj2_transform`]: the inverse is run once and compared, so a
/// transform that cannot reproduce the block is refused at *encode* time and never
/// discovered at extraction (the format definition §5.2).
pub fn bcj3_transform(data: &[u8]) -> Option<Vec<u8>> {
    let mut v = data.to_vec();
    filters::x86_bcj3(&mut v, false);
    let mut back = v.clone();
    filters::x86_bcj3(&mut back, true);
    if back != data {
        return None;
    }
    Some(v)
}

/// Invert the one filter whose inverse is a whole-buffer transform, in place.
///
/// BCJ only, by contract: every other id is inverted by a different mechanism inside
/// [`decode_with_dict`] (RECORDS/COLUMN rebuild the block, DELTA_PREV XORs against the
/// history), so an id that reached here would be silently *not* inverted. Nothing may
/// call this with an id other than [`FILTER_BCJ`].
pub fn undo_filter(filter: u8, data: &mut [u8]) {
    debug_assert!(
        filter == FILTER_BCJ || filter == FILTER_BCJ2 || filter == FILTER_BCJ3,
        "undo_filter only knows the three branch converters"
    );
    match filter {
        FILTER_BCJ => filters::x86_bcj(data, true),
        FILTER_BCJ2 => filters::x86_bcj2(data, true),
        FILTER_BCJ3 => filters::x86_bcj3(data, true),
        _ => {}
    }
}

/// Whether the word transform may be tried in front of the LZ lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordMode {
    /// Never (`--no-words`).
    Off,
    /// Where the transform collapses the block, which is the shape it wins on
    /// (json 59.1 % of the input, csv 57.7 %, prose 87-88 %).
    Auto,
    /// Every block (`--words`).
    Force,
}

/// an earlier sweep spike: is the cross-block window in `anchor` mode? Same variable the writer reads
/// (`writer::xwin_mode`), so the flag the payload reports matches the prefix it used.

/// an earlier sweep: will the primed parse beat the plain one *on this block*?
///
/// The shipped `history_sample_gain` reads a 512 KiB slice with `greedy` and was tuned
/// for the ratio lanes, where a block is CM and the LZ pass is only a candidate. Handed
/// a `balanced` block it fires on JSON - whose files share keys - and the DP parse it
/// then displaces is 10 % worse. Both parses here run over the *whole* block with the
/// cheap greedy params, which is the same question the DP parse answers, for about a
/// tenth of its cost.
fn xwin_greedy_gain(data: &[u8], history: &[u8]) -> bool {
    const MIN_BLOCK: usize = 64 << 10;
    const DICT_FRAME: usize = 8;
    if data.len() < MIN_BLOCK || history.len() < 4096 {
        return false;
    }
    let p = lz::LzParams::greedy();
    let plain = lz::encode_block(data, &p);
    let primed = lz::encode_dict_block(data, &p, history, 0);
    primed.len() + DICT_FRAME < plain.len()
}

fn xwin_anchor() -> bool {
    static A: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *A.get_or_init(|| {
        std::env::var("CAT_XWIN")
            .map(|v| v == "anchor")
            .unwrap_or(false)
    })
}

/// Encode one block at `profile`, with no history prefix.
pub fn encode(data: &[u8], profile: Profile) -> Encoded {
    encode_with_history(data, profile, None, WordMode::Auto, Knobs::default())
}

/// Hash buckets `fastest` asks the token parser for, as a power of two.
///
/// The parser fills `2^bits` four-byte slots before it looks at the first byte, so this is
/// a *per block* cost where the parse is a per byte one: at the chosen 256 KiB geometry
/// 2^15 is 128 KiB of memset against a 256 KiB block, and the sweep in the measurement log
/// (2^15..2^20 at 256 KiB..4 MiB) is what puts the knee there. Bigger only pays on blocks
/// bigger than the profile's own, which is why [`fastest_params`] scales it back down but
/// never up.
pub const FASTEST_HASH_BITS: u32 = 15;

/// The `fastest` lane's parse: one hash probe per position and no stage behind it.
///
/// `depth: 1` is the whole of the parse. `fast` walks 32 candidates down the chain and
/// pays for it in cache misses, which is where the second half of its pack time goes
/// after the rANS stage; here the walk visits the head slot once and stops. The one-step
/// lazy rule inside the shared token loop ([`fast::encode_tokens`]) still runs - it is
/// part of the token lane's grammar, not a parameter - but it is bounded to four steps
/// and only fires on a position that already matched, and the match it declines is the
/// one the *next* probe finds.
///
/// `rans`/`huff`/`wide` off is what makes the payload a **method 3** raw token stream
/// (§5.1.1): a declared decoder memory and the tokens, with no model, no frequencies and
/// no renormalisation, so the reader spends its time expanding matches instead of
/// rebuilding an entropy model. `split` is irrelevant without a stage in front of it and
/// is left off so no reader has to consider it.
///
/// The hash table is sized to the block, not to the constant: past `2^bits <= len / 4`
/// the buckets hold fewer than four positions each and the memset is the whole cost, and
/// `-b` lets a caller hand this lane a block four times the profile's own.
pub fn fastest_params(len: usize, knobs: &Knobs) -> fast::FastParams {
    let scaled = (usize::BITS - (len.max(1)).leading_zeros()).saturating_sub(2);
    let bits = match knobs.hash_bits {
        Some(n) => n.clamp(12, 24),
        None => FASTEST_HASH_BITS.min(scaled.max(12)),
    };
    fast::FastParams {
        // One probe: the chain walk visits the head slot and stops.
        depth: knobs.depth.unwrap_or(1).clamp(1, 4096),
        hash_bits: bits,
        // No entropy stage, no distance escape, no split coder: the payload is method 15,
        // the LZ4-class token stream, which is 7.0x the pack speed and 2.9x the decode of
        // the payload `fast` carries at 2.056 against 2.890 (the measurement log 2.126). Method 3
        // was this profile's first lane and is 3-4x slower to pack on the same corpora.
        rans: false,
        huff: false,
        wide: false,
        split: false,
        lz4: true,
        ..fast::FastParams::fast()
    }
}

/// Encode one block, optionally letting the LZ lane reference the block that
/// The encoder's experiment knobs, in one place.
///
/// These started life as three positional `bool`s in this signature and two more in
/// the writer, which meant every added knob touched four call sites and every call
/// site read `false, false, false` with no idea which was which. They are
/// encoder-only: a payload says in its method byte what a reader has to do, so
/// nothing here can change how an archive decodes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Knobs {
    /// Huffman stage on the fast token stream (`--huff`).
    pub huff: bool,
    /// Distance escape past 64 KiB in the fast token stream (`--wide`).
    pub wide: bool,
    /// rANS stage, on for `fast` unless the profile says otherwise (`--rans`).
    pub rans: bool,
    /// Hash buckets for the fast chain, as a power of two (`--hash-bits`).
    pub hash_bits: Option<u32>,
    /// Chain steps per position in the fast lane's parser (`--depth`). Encoder-only.
    pub depth: Option<u32>,
    /// The writer has spare workers, so a block may run its candidate passes at the
    /// same time instead of one after the other. Scheduling only: every candidate is
    /// still encoded over the whole block and the smallest payload still wins, so the
    /// archive is byte-identical either way.
    pub parallel: bool,
    /// `-l/--level`, when the caller set one. The level picks a profile and a block
    /// geometry, and inside the ratio lanes it now also picks how many CM model
    /// candidates are worth a pass: before this, `-p mid -l 1` cost exactly the wall
    /// clock of `-p mid -l 9` and only compressed worse, because the candidate set was
    /// unconditional.
    pub level: Option<u32>,
    /// How many CM candidate passes may run *at once* for one block. `0` means "all of
    /// them", which is what every run did before the budget had a say: the five candidates
    /// are pure functions of the block compared by length, so serialising them into
    /// batches changes no byte of the archive - only how much table memory is live.
    pub cm_tables: usize,
}

/// came before it as a dictionary.
///
/// `history` is the raw content of the previous block and its block index. The
/// payload then decodes as if that block came first, which is what makes an
/// archive of near-identical files or one huge file split across blocks behave
/// like a solid stream without giving up the block framing. The flag is only
/// spent when the cheap long-match probe says the prefix is really shared, so
/// blocks of unrelated files stay independent (and randomly accessible).
pub fn encode_with_history(
    data: &[u8],
    profile: Profile,
    history: Option<(u32, &[u8])>,
    words: WordMode,
    knobs: Knobs,
) -> Encoded {
    encode_form(data, profile, history, words, knobs, None)
}

/// The smallest block a *voted* form may be tried on: below this the ladder is cheap enough
/// that a wrong vote costs less than the pass that would price it, and the blocks are small
/// enough that the lane spread the vote can get wrong is a handful of bytes.
const VOTE_MIN_BLOCK: usize = 1 << 20;
/// One form of the block - a filter id and the bytes it transforms the block to.
///
/// The vote is only exact if every form it is *deciding between* is coded by the same
/// machinery that would ship it, so a form here is not a price: it is the input to a whole
/// [`encode_form`] pass, ladder included. See the earlier notes and
/// [`encode_with_history`]'s vote sites.
struct VotedForm {
    filter: u8,
    bytes: Vec<u8>,
}

/// Code every form of a voted block and return the one with the smallest **payload**.
///
/// This is the whole of the fix for the earlier notes: the vote used to
/// compare `cm_primary_price` on one lane and hand the winner to a 22-lane ladder, which
/// compares `P(A)` with `P(B)` where the archive is decided by `min(A)` against `min(B)`. Here
/// both minima are computed, so the loser is measured instead of estimated and the vote cannot
/// pick a form that ships more bytes than one it rejected.
///
/// The order is the caller's, and a form only replaces the incumbent when it is *strictly*
/// smaller - so a tie keeps the form the sniff (or the caller's list order) preferred, and a
/// block where the extra forms gain nothing writes exactly the archive it wrote before.
fn encode_best_form(
    data: &[u8],
    profile: Profile,
    history: Option<(u32, &[u8])>,
    words: WordMode,
    knobs: Knobs,
    forms: Vec<VotedForm>,
) -> Encoded {
    // Two ids can produce the *same* bytes - `BCJ2` and `BCJ3` differ only in the
    // `0F`-prefixed class, so on a block without one their streams are equal byte for byte,
    // and a block where the ids coincide would otherwise pay a whole ladder pass for an
    // identical answer that cannot win a tie. Dropping a duplicate form cannot change the
    // outcome: the first form with those bytes is still coded, and a later one with equal
    // bytes can only tie it.
    let mut unique: Vec<VotedForm> = Vec::with_capacity(forms.len());
    for form in forms {
        if !unique.iter().any(|u| u.bytes == form.bytes) {
            unique.push(form);
        }
    }
    let mut best: Option<Encoded> = None;
    for form in unique {
        let arm = encode_form(data, profile, history, words, knobs, Some(form));
        // `shipped_len`, not `payload.len()`: an arm the codec could not shrink is a *stored*
        // block, whose payload is empty and whose record is the block itself. Comparing raw
        // payload lengths would make that arm look free and store every block it was offered.
        match &best {
            Some(b) if arm.shipped_len(data) >= b.shipped_len(data) => {}
            _ => best = Some(arm),
        }
    }
    best.expect("a vote always has at least one form")
}

fn encode_form(
    data: &[u8],
    profile: Profile,
    history: Option<(u32, &[u8])>,
    words: WordMode,
    knobs: Knobs,
    // A form the caller has already decided on: the filter and the bytes it produces. `None`
    // is the ordinary path, which sniffs a filter and, at `ultra`, *votes* between the forms
    // by coding each of them (see the vote sites below). An arm never votes: it is one of
    // the forms a vote is comparing, so a vote inside it would recurse.
    forced: Option<VotedForm>,
) -> Encoded {
    if data.len() < 64 {
        return Encoded::stored(data, Reason::StoredTiny);
    }
    // History is only usable below the dictionary method's block limit, and only
    // where the block shares long runs with its predecessor. The coverage is
    // measured once here because two decisions read it: whether the store probe
    // may reject the block, and whether the LZ lane gets the prefix.
    // The size limit is the *LZ* dictionary method's; the PAQ lane can be primed from a
    // whole predecessor block, so it is applied where that method is chosen, not here.
    let history = history.filter(|(_, h)| !h.is_empty());
    // `ultra` primes every block from one anchor and never from its predecessor (see
    // `writer::encode_window`), so at that profile any history handed in *is* the anchor:
    // which block a primed payload names is decided by the profile, not by the lane that
    // won. This is what made a version series at `ultra` fail its own verification - the
    // XOR-delta and dictionary lanes report a history prefix without naming the anchor,
    // so the writer wrote a predecessor chain and the reader primed from the wrong block
    // (the measurement log §2.118).
    let anchored = profile == Profile::Ultra;
    let coverage = match history {
        Some((_, h)) => long_match_coverage(data, h),
        None => 0,
    };
    // Hoisted so the C2 fast-lane gate below can reuse the verdict instead of
    // paying for a second entropy sample + duplicate probe per block.
    let incompressible = looks_incompressible(data);
    if incompressible && coverage < HISTORY_STRONG_PM {
        return Encoded::stored(data, Reason::StoredIncompressible);
    }

    // A block that is a near-copy of its predecessor is coded as the XOR against
    // it: a version series differs in a few hundred small regions (99.961 % of the
    // bytes identical on the measured corpus), and the XOR turns that into zero
    // runs. The trial is a fast-coder sample on both forms, so a block that is not
    // a near-duplicate keeps the normal path.
    if let Some((_id, hist)) = history {
        if let Some(delta) = prev_delta(data, hist) {
            // The delta is a transform, not a coder choice: it follows the same
            // profile ladder as an ordinary block, so a fast run stays fast.
            let (mut payload, mut codec, mut reason) = if profile == Profile::Fast {
                (
                    fast::encode_block(&delta, &fast::FastParams::fast()),
                    CODEC_FAST,
                    Reason::FastWon,
                )
            } else {
                (lz::encode_block(&delta, &lz_max()), CODEC_LZ, Reason::LzWon)
            };
            // The delta is cheap for LZ; CM can still win on the residual, but it
            // costs a full pass, so it is only tried when the block is small. `ultra`
            // is a ratio profile and must be a superset of `max`: it was missing from
            // this list, so a snapshot block at `ultra` never had its residual coded
            // by CM at all, whatever its size.
            let delta_cm_cap = if profile == Profile::Ultra {
                64 << 20
            } else {
                4 << 20
            };
            if matches!(
                profile,
                Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra
            ) && delta.len() <= delta_cm_cap
            {
                let mut cmp = cm::CmParams::max();
                cmp.mem_bits = cm_mem_bits(profile, data.len());
                let cm_payload = cm::encode_tuned_v5_apm_block(&delta, &cmp);
                if cm_payload.len() < payload.len() {
                    payload = cm_payload;
                    codec = CODEC_CM;
                    reason = Reason::CmWon;
                }
            }
            if payload.len() < data.len() {
                return Encoded {
                    codec,
                    filter: filters::FILTER_PREV,
                    payload,
                    reason,
                    history: true,
                    anchor: anchored,
                };
            }
        }
    }

    // The header may only name a filter that the payload actually carries. A
    // rejected filter (gain gate or self-verify) must fall back to `none`, or
    // extraction would invert a transform that was never applied.
    // The LZ lanes below `mid` take the columnar transform when a cheap sniff says the
    // block is a table and the measured trial agrees. `mid`/`max`/`ultra` do not: there
    // the column lane is a CM method (71) that transposes and models the block itself,
    // and a block filter on top would transpose twice and desynchronise the two.
    // The BCJ decision comes first: an executable block keeps BCJ and never sees the
    // column transform (the two are mutually exclusive - a table is not code).
    let rans = knobs.rans || profile == Profile::Fast;
    // Both stages on for `fast` was measured and is not worth it: with
    // `wrap_stage_best` the pooled ratio moves 3.474 -> 3.475 (+0.03 %) and pack
    // 191.5 -> 163 MB/s (-15 %). Huffman only wins the blocks where rANS declines
    // to code at all, and there are too few of them. So rANS stays the `fast`
    // default and `--huff` keeps asking for the other one (or for both, which then
    // keeps the smaller per block).
    let huff = knobs.huff;
    let fp = if profile == Profile::Fastest {
        fastest_params(data.len(), &knobs)
    } else {
        fast::FastParams {
            huff,
            wide: knobs.wide,
            rans,
            hash_bits: knobs
                .hash_bits
                .unwrap_or(fast::DEFAULT_HASH_BITS)
                .clamp(12, 24),
            depth: knobs
                .depth
                .unwrap_or(fast::FastParams::fast().depth)
                .clamp(1, 4096),
            ..fast::FastParams::fast()
        }
    };

    // `fastest` applies no filter: the sniff is a 64 KiB scan and the BCJ pass is
    // another full pass over the block, and both exist to make a *payload* smaller.
    // This profile sells throughput, so the block is coded as it lies.
    let base = if profile == Profile::Fastest {
        FILTER_NONE
    } else {
        choose_filter(data)
    };
    // On the LZ lanes a table is transposed, and *which* of the two column ids is used is
    // a size decision on the bytes that differ (`column_choice`).
    let column = match profile {
        Profile::Fast if base == FILTER_NONE && tabular_sniff(data) => {
            column_choice(data, &fp).map(|(id, v, coded)| (id, v, Some(coded)))
        }
        Profile::Balanced | Profile::FastPlus if base == FILTER_NONE && tabular_sniff(data) => {
            column_choice_margins(data).map(|(id, v)| (id, v, None))
        }
        _ => None,
    };
    // `FILTER_NONE` borrows the block: the old path copied every block - 32 MiB per block
    // at the ratio profiles, 1 MiB at `fast` - only to hand the copy to a codec that reads
    // it. A filter that is actually applied still owns its transformed copy.
    // Read before the form is consumed: only the ordinary path votes, never an arm.
    let vote_allowed = forced.is_none();
    let (filter, mut filtered, mut column_payload) = match forced {
        // A form the caller named: the bytes are the ones that form produces, and nothing
        // here may transform them again.
        Some(form) => (form.filter, std::borrow::Cow::Owned(form.bytes), None),
        None => match column {
            Some((id, v, coded)) => (id, std::borrow::Cow::Owned(v), coded),
            None if base == FILTER_NONE => (FILTER_NONE, std::borrow::Cow::Borrowed(data), None),
            None => match apply_filter(base, data) {
                Some(v) => (base, std::borrow::Cow::Owned(v), None),
                None => (FILTER_NONE, std::borrow::Cow::Borrowed(data), None),
            },
        },
    };
    // `ultra` votes on the block filter *by coding every form*, because the choice between
    // the branch converters is a measurement and not a detector, and a measurement of one
    // lane is not the quantity the archive pays.
    //
    // This used to price each form with `cm_primary_price` - one lane of the ~22 the ladder
    // runs - and hand the winner to the ladder. That compares `P(A)` with `P(B)` where the
    // archive is decided by `min(A)` against `min(B)`, and the two forms' ladders collapse
    // differently: on `enwik8`'s 8 MiB block the primary lane sits 2.62 % above the ladder's
    // winner on the raw form and 2.06 % on the transformed one, so a vote that measured
    // -1.450 % shipped -0.883 %. On `silesia` the sign was wrong and the block grew 4,347 B
    // (the earlier notes §2, §3; `the measurement log` §140).
    //
    // So each form is now handed to a whole `encode_form` pass, ladder and all, and the
    // smallest *payload* wins - the shape `FILTER_PREV` (id 6) already had, lifted from a
    // pair of transforms to a set of them. A vote that prices a lane can be wrong by the
    // lane's spread; this one cannot be wrong at all: the loser is coded and measured
    // rather than estimated.
    //
    // What it costs is one whole pass per losing form, and it is paid only where a filter is
    // actually offered: an executable block of `VOTE_MIN_BLOCK` bytes or more, at `ultra`,
    // which is the ratio-only profile. Nothing stored, plain, fast or `max` reaches it.
    if vote_allowed
        && profile == Profile::Ultra
        && filter == FILTER_BCJ
        && data.len() >= VOTE_MIN_BLOCK
    {
        let base = std::mem::replace(&mut filtered, std::borrow::Cow::Borrowed(&[] as &[u8]));
        let mut forms = vec![VotedForm {
            filter: FILTER_BCJ,
            bytes: base.into_owned(),
        }];
        for (id, cand) in [
            (FILTER_BCJ2, bcj2_transform(data)),
            (FILTER_BCJ3, bcj3_transform(data)),
        ] {
            if let Some(bytes) = cand {
                forms.push(VotedForm { filter: id, bytes });
            }
        }
        return encode_best_form(data, profile, history, words, knobs, forms);
    }
    // The same exact vote, one form further: `ultra` offers the reversible text transform
    // (`FILTER_TEXT`, id 12) against the plain form, and *codes both* rather than pricing one
    // lane of each.
    //
    // The gate is the wordiness sample the `fast` lane already uses to admit its word
    // transform (`filters::WORDINESS_MIN`), so "is this text" has one definition in the tree
    // rather than two, and a block that is not text - `binaries`, `media`, `random` - pays
    // neither the transform nor the second pass. The id is offered against `FILTER_NONE` only:
    // a block the branch vote reached is code, not text, and the two gates are exclusive.
    //
    // This is the gate `the measurement log` §140 wanted and could not have. With a one-lane vote
    // it reached four blocks, approved the transformed form on `silesia`, and grew that corpus
    // 4,347 B: the vote measured the *primary lane's* difference and the ladder shipped
    // another. Coding both forms makes the vote exact, so the transform can be offered as a
    // pure measurement - a block it wins ships, a block it loses keeps the bytes it had.
    //
    // Both length-changing ids are offered here, in one list, because the rule is the same one
    // and the two proposals cannot both ship: a block carries one id, so a block that happens
    // to be both text and a container would otherwise be decided by whichever gate was written
    // first. Each keeps its own admission test - wordiness for id 12, a magic scan plus a walk
    // that rebuilds for id 11 - and a form that is not admitted is simply not in the list, so a
    // block that passes neither pays nothing and keeps the payload it had.
    //
    // # Filter 11, the container replay
    //
    // Its transform *always* expands (the container is 1.16x the file on `media`), so no cheap
    // sample can price it and it can only be justified by coding both forms. The gate is
    // `looks_replayable` - the magics the parsers in `crate::replay` require - so a block with
    // no zip, no PNG IDAT and no GIF pays one scan and nothing else; `apply_filter` then has to
    // find a container it can walk *and rebuild*, so a block that carries a magic but no
    // complete container costs a parse and no model pass. `apply` runs the inverse and compares
    // before it answers, which is the writer's self-check for this id: the id is recorded only
    // where the container has already reproduced the block.
    //
    // Order matters only for ties, and the order is the existing one: a tie keeps the earliest
    // form, so text (the narrower gate, and the id that shipped first) wins a tie against the
    // container. Both are strictly-smaller-wins, so a form that pays nothing moves no byte.
    let text_form = if vote_allowed
        && profile == Profile::Ultra
        && filter == FILTER_NONE
        && data.len() >= VOTE_MIN_BLOCK
        && filters::wordiness(&data[..data.len().min(filters::WORDINESS_SAMPLE)])
            >= filters::WORDINESS_MIN
    {
        text_transform(data).map(|t| VotedForm {
            filter: FILTER_TEXT,
            bytes: t,
        })
    } else {
        None
    };
    let replay_form = if vote_allowed
        && profile == Profile::Ultra
        && filter == FILTER_NONE
        && data.len() >= VOTE_MIN_BLOCK
        && crate::replay::looks_replayable(data)
    {
        crate::replay::apply(data).map(|c| VotedForm {
            filter: FILTER_REPLAY,
            bytes: c,
        })
    } else {
        None
    };
    if text_form.is_some() || replay_form.is_some() {
        let plain = std::mem::replace(&mut filtered, std::borrow::Cow::Borrowed(&[] as &[u8]));
        let mut forms = vec![VotedForm {
            filter,
            bytes: plain.into_owned(),
        }];
        forms.extend(text_form);
        forms.extend(replay_form);
        return encode_best_form(data, profile, history, words, knobs, forms);
    }

    // The word transform, when the caller asked for it (`--words`): replacing each
    // repeated word with a short code before the token/LZ lanes measured -3.1 % on
    // enwik8, -3.1 % on the source tree, -4.1 % on the many-file corpus, -4.4 % on json,
    // -6.8 % on csv and -8.3 % on logs at `fast`, and -1.4 to -11.7 % at `balanced`,
    // end to end on whole corpora (the measurement log section 2.49). It is off by default
    // because it costs a second pass over the block - +41 % pack at `fast`, +89 % at
    // `balanced` on enwik8 - and both forms are tried and the smaller kept, so it
    // cannot lose ratio, only time.
    // The token stream is produced once and shared by both lanes that can use it: the
    // transform is the cheap half, and running it twice was the cost this shape removes.
    // Both token alphabets are built and the shorter stream is coded. The one-byte form
    // (method bytes 6/7) wins wherever a block has a rich vocabulary and enough rare byte
    // values to spend on codes - -4.1 % on logs, -4.2 % on csv, -3.4 % on json against the
    // two-byte form - while a source tree or a many-file corpus can go the other way
    // (+0.5 %), because there the escape bytes are common enough to eat the saving.
    // Building both costs two transforms and one coder pass; coding both would cost two
    // coder passes, and the transform is the cheap half (the measurement log §2.52).
    // The transform runs once on the blocks where the one-byte alphabet is decisive, and
    // twice where it is not, in which case the shorter of the two streams is coded. Coding
    // both and letting the coder arbitrate was measured: it moves 0.1 % and costs up to
    // +40 % pack on the big text lanes, so stream size is the decider (the measurement log §2.54).
    // The transform is also offered *automatically* on the two LZ profiles, decided per
    // block by how far it collapses the stream - the one number that separates the data it
    // wins on from the data it loses on. Measured at `balanced` on whole corpora: json
    // 5,111,430 -> 4,688,280 B (-8.28 %, the one-byte stream is 59.1 % of the input), csv
    // 2,964,804 -> 2,714,714 B (-8.44 %, 57.7 %) and tree 11,544,670 -> 11,409,868 B
    // (-1.17 %, 87.5 %). The transform pass itself is cheap (hundreds of MB/s against the LZ
    // lane's 20); what `--words` costs is the *second coder pass*, and that is what this gate
    // spends only where the transform collapsed the block to 80 % or less of its length -
    // prose sits at 87-88 %, so it never pays the extra pass.
    let tries_words = match words {
        WordMode::Off => false,
        // `fastest` has nothing to compare the transform against: it runs one candidate per
        // block, so a tokenised stream would either replace the plain one unconditionally -
        // and the transform loses on binaries and media - or be built and dropped, which is
        // a whole extra pass for no decision. The profile's contract is one parse, so the
        // word lane is off there, `--words` or not (README: the flag is documented for the
        // two lanes that compare).
        WordMode::Auto | WordMode::Force => {
            !matches!(profile, Profile::Fastest)
                && (matches!(words, WordMode::Force)
                    || matches!(profile, Profile::Fast | Profile::Balanced))
        }
    };
    // The word lane is the fast lane's one pass that runs before any candidate is
    // compared, so it is the one that needs an admission test rather than a size
    // arbitration: building the token stream is 10-20 % of a block's encode, and on a
    // block where nothing can come of it (`binaries`, `media`) that is the whole return.
    // Where it pays it is worth 1.5-9.7 % of the block (`enwik8`, `silesia`, `logs`,
    // `csv`, `versioned`). `filters::wordiness` reads one 64 KiB window and separates the
    // two clusters; the threshold and the per-block measurement behind it are on that
    // constant.
    //
    // Only `Auto` is gated, and only on `fast`: `--words` is a caller naming the
    // candidate, and `balanced`'s arm already spends the pass only where the transform
    // collapsed the block to 80 % or less, which is a measurement rather than a proxy.
    let word_lane_admitted = profile != Profile::Fast
        || !matches!(words, WordMode::Auto)
        || filters::wordiness(&filtered[..filtered.len().min(filters::WORDINESS_SAMPLE)])
            >= filters::WORDINESS_MIN;
    let tries_words = tries_words && word_lane_admitted;
    // `fast` tries it on every block the sample admits, `balanced` only where the
    // transform collapses the block. The fast coder is cheap enough that the second pass
    // hides in the wall clock there: forcing
    // the candidate on nine corpora at `fast` measured tree -2.79 %, enwik8 -3.60 %, silesia
    // -1.13 %, canterbury -2.12 %, smallfiles -4.05 % and json/binaries/versioned unchanged,
    // for +0 to +31 % of a sub-second pack. `balanced` cannot afford that (+56 to +108 %).
    // A block that already carries the column transform has all of its runs in *rows* of
    // one column; the token pass cannot pay there (csv at `fast`: 3,572,848 B either way for
    // 299 -> 434 ms), so the column case keeps the collapse gate even on `fast`.
    let forced = matches!(words, WordMode::Force)
        || (matches!(words, WordMode::Auto) && profile == Profile::Fast && filter != FILTER_COLUMN);
    let mut tokenised: Option<(Vec<u8>, bool)> = None;
    if tries_words {
        let (one, two_len) = filters::words_encode_1b_with_two_len(&filtered);
        // The collapse gate is a proxy for "will the token stream pay", and at `balanced` the
        // proxy was too strict: a block that keeps 88 % of its bytes - prose, a source tree -
        // still gains 1.1-2.1 % from the token lane, and the gate was refusing exactly those.
        // Measured whole-corpus at `balanced`, forcing the candidate everywhere gives tree
        // -1.13 %, enwik8 -2.12 %, smallfiles -1.44 %, and *no* change on json, csv,
        // canterbury or versioned (their payloads are compared by size, so a block where the
        // token lane loses keeps what it had). The price is the second LZ pass: tree 2.96 ->
        // 5.08 s, enwik8 14.3 -> 23.8 s, smallfiles 1.30 -> 2.16 s, which is why the gate
        // stays at 80 % for the speed profiles and moves to 95 % only here. `mid` and above
        // do not read this gate at all: their CM lane wins those blocks with or without the
        // transform (measured: `mid --words` is byte-identical on every corpus).
        // `fastplus` never reaches this line: `tries_words` above is false for it, because
        // the second coder pass is 8.6 % of that lane's wall for 1.30 % of its bytes
        // (the earlier notes §3) - a trade the round's 2× rule refuses. `--words` still
        // forces the candidate there, which is how the arm was measured.
        let gate = if profile == Profile::Balanced { 95 } else { 80 };
        let collapsed = (one.len() as u64) * 100 <= (filtered.len() as u64) * gate;
        if forced || collapsed {
            let decisive = (one.len() as u64) * 1000 <= (two_len as u64) * 970;
            if decisive {
                if one.len() < filtered.len() {
                    tokenised = Some((one, true));
                }
            } else if two_len < one.len() && two_len < filtered.len() {
                // Exact length, so the second transform only runs when it can win: when the
                // estimate already says the one-byte stream is shorter, building the other form
                // would be a pass that cannot change the choice. It still runs where the two-byte
                // stream is the shorter one by a little, which is a pass for no ratio (logs at
                // `fast` pays +132 % for it) - the alternative, a margin, lost 0.2 % on tree.
                tokenised = Some((filters::words_encode(&filtered), false));
            } else if one.len() < filtered.len() {
                tokenised = Some((one, true));
            }
        }
    }
    // an earlier sweep track A, candidate C2: at `balanced` the fast lane is paid on
    // every block and wins none of them - a `catzip info` survey of all eleven
    // baseline archives shows fast 0 blocks on every pooled corpus (only media
    // ships fast 1 / store 7). The lane's payload feeds only the `Balanced`
    // arm's decision below, so skipping it there is byte-identical wherever
    // the lane would not have won. The `incompressible` exception keeps the
    // lane on blocks the store return above cannot fire on; at `balanced`
    // that return always fires first (coverage is 0 - the writer never hands
    // this profile history, see `writer::encode_window`'s `history_for`), so
    // the exception is inert today and the gate is simply "not balanced".
    // Every other profile keeps the lane: `fastest` archives stay
    // byte-identical.
    // `midfast` KEEPS the token lane, and that is a measured decision: skipping it is
    // not free at a ratio profile. Its payload is what the 20:1 duplicate probe reads
    // (`lz_is_decisive` below), and that probe is what keeps the CM trial off a version
    // series - `mid` packs `versioned` in 10.6 s because six of its seven blocks are
    // recognised as copies before the model runs. Skipped, `json` grew 12,254 B and
    // `versioned`'s blocks all took the trial. `CAT_MF_FAST=0` is the arm that shows it.
    let fast_lane = (!matches!(profile, Profile::Balanced | Profile::FastPlus) || incompressible)
        || (profile == Profile::MidFast && midfast_keep_fast_lane());
    let fast_payload = if fast_lane {
        // `fastest` asks for the token lane and nothing else: no column trial, no word
        // stream, no second candidate to compare against, so the shared block below -
        // which exists to arbitrate between them - is skipped whole. `filtered` borrows
        // `data` at this profile (no filter is chosen above), so this is one parse of the
        // block and one write of its tokens.
        //
        // An empty payload means the lane itself reported the block as incompressible
        // (`fast::encode_block_stored`): the stream did not beat the block, nothing that a
        // stored block would read was written, and no second buffer was built for it. The
        // arm below treats empty as "store".
        if profile == Profile::Fastest {
            fast::encode_block_stored(&filtered, &fp).unwrap_or_default()
        } else {
            // `huff` is opt-in (CLI `--huff`): the token stream goes through the Huffman
            // stage. `wide` is opt-in too (`--wide`): the same stream with a distance
            // escape past 64 KiB. `rans` is ON for the `fast` profile by decision (the
            // owner chose ratio over decode on 2025-12-08): it is worth +12.5 % of pooled
            // ratio (3.088 -> 3.475, 24 threads, medians of 3) for 21-31 % of in-memory
            // decode, while the extract path moves 170.4 -> 171.5 MB/s because it is I/O
            // bound. Other profiles keep it off so no other lane's ratio or decode moves.
            // The two candidates are pure functions of `filtered` and the token stream, and
            // the winner is decided by `payload.len()` - so they may run side by side, and
            // the archive cannot change. On the text corpora the word lane is forced on
            // every block, so this is two full token+rANS passes that used to queue.
            let best = match &tokenised {
                Some((tok, one)) if knobs.parallel => {
                    let flat = &filtered;
                    std::thread::scope(|s| {
                        let tok_h = s.spawn(|| {
                            let t = if *one {
                                fast::encode_tokenised_block_1b(tok, flat.len(), &fp)
                            } else {
                                fast::encode_tokenised_block(tok, flat.len(), &fp)
                            };
                            if t.is_empty() {
                                None
                            } else {
                                Some(t)
                            }
                        });
                        let mut best = match column_payload.take() {
                            Some(p) => p,
                            None => fast::encode_block(flat, &fp),
                        };
                        if let Some(Some(t)) = tok_h.join().ok() {
                            if t.len() < best.len() {
                                best = t;
                            }
                        }
                        best
                    })
                }
                _ => {
                    let mut best = match column_payload.take() {
                        Some(p) => p,
                        None => fast::encode_block(&filtered, &fp),
                    };
                    if let Some((tok, one)) = &tokenised {
                        let t = if *one {
                            fast::encode_tokenised_block_1b(tok, filtered.len(), &fp)
                        } else {
                            fast::encode_tokenised_block(tok, filtered.len(), &fp)
                        };
                        if !t.is_empty() && t.len() < best.len() {
                            best = t;
                        }
                    }
                    best
                }
            };
            // `fast` used to re-encode a table the column gate had already refused here, on
            // the theory that the gate prices both forms with `rans` off while the payload
            // codes with it on, so the gate could turn down a form the payload would have
            // taken. It cost a full encode plus a transposition round-trip on every table
            // block - and it bought nothing that could be measured: on the `versioned`
            // corpus at `--profile fast` the archive is byte-identical with and without it,
            // and across the six quick corpora the same. A second chance is only worth
            // paying for when the gate's two prices were close (`column_choice` rejects at
            // 2 %); that is a margin plumbed out of the gate, not an unconditional encode.
            best
        } // end of the arbitration between candidates: `fastest` returned before it
    } else {
        // C2: the fast lane is skipped - no payload, and `fast_wins` below
        // stays false so no arm can ship an empty fast payload.
        Vec::new()
    };
    let fast_wins = fast_lane && fast_payload.len() + 1 < data.len();

    match profile {
        Profile::Fastest => {
            // One payload, one question: did the token stream shrink the block? The token
            // lane's own stored form (method 0) would cost a method byte for the same
            // bytes, so a block it cannot shrink becomes a codec-0 store instead - which
            // is also the container's own rule (`Encoded::stored`), and the reason
            // `fastest` on already-compressed data is a memcpy with a checksum.
            //
            // `fastest` deliberately does *not* spend the duplicate probe's verdict here.
            // `fast` asks whether a block is one random region repeated and hands that to a
            // greedy LZ pass, which is a full second encode for a ratio this profile does
            // not sell; the block is stored and the bytes are the input's own.
            //
            // An empty payload is the lane's own "it did not beat the block" answer, and
            // it is the same condition as the length test below (`encode_block_stored`
            // returns `None` exactly where `len + 1 >= data.len()`); both are read so that
            // an empty payload can never be mistaken for a codec-1 block of zero bytes.
            if !fast_payload.is_empty() && fast_payload.len() + 1 < data.len() {
                Encoded {
                    codec: CODEC_FAST,
                    filter: FILTER_NONE,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
                    anchor: false,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Fast => {
            // A transposed table is a handful of very long runs, and the *cheapest* LZ parse
            // codes that far better than the fast coder: on the 20.1 MB csv corpus this takes
            // `fast` from 5,554,001 B to 3,572,848 B (-35.7 %) for 125 -> 240 ms, i.e. 84 MB/s
            // against `balanced`'s 22 MB/s at 2,964,804 B. The candidate only runs on a block
            // the column filter already accepted, it is compared by size like every other
            // candidate, and no other block pays for it - which is why it is not behind a
            // switch: the ratio win is large and the profile stays the fastest of the five.
            let mut fast_payload = fast_payload;
            let mut codec = CODEC_FAST;
            let mut reason = Reason::FastWon;
            if matches!(filter, FILTER_COLUMN | FILTER_COLUMN_DELTA) {
                let g = lz::encode_block(&filtered, &lz::LzParams::greedy());
                if !g.is_empty() && g.len() < fast_payload.len() {
                    fast_payload = g;
                    codec = CODEC_LZ;
                    reason = Reason::LzWon;
                }
            }
            if !fast_wins && duplicate_probe_pm(&filtered) >= REPEAT_PM {
                // The token lane stores this block because its window is 64 KiB, not
                // because the bytes are random: a block that is one incompressible region
                // repeated is uniform to the byte histogram and 16:1 to a wide window.
                // The LZ lane has a 64 MiB dictionary, and a greedy pass on it is a
                // fraction of what the profile spends anyway. Compared by size, so it can
                // only shrink the block, and it only runs where the probe says the block
                // repeats - the `random` corpus never reaches here.
                let g = lz::encode_block(&filtered, &lz::LzParams::greedy());
                if !g.is_empty() && g.len() < fast_payload.len() {
                    fast_payload = g;
                    codec = CODEC_LZ;
                    reason = Reason::LzWon;
                }
            }
            // `fast_wins` was measured on the token lane's payload; the column and repeat
            // candidates above may have replaced it, so the question is asked again here.
            if fast_payload.len() + 1 < data.len() {
                Encoded {
                    codec,
                    filter,
                    payload: fast_payload,
                    reason,
                    history: false,
                    anchor: false,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Balanced | Profile::FastPlus => {
            // The parse: `balanced` prices the DP, `fastplus` walks a short hash chain.
            // Everything else in this arm - the tokenised-words candidate, the store rules,
            // the coder - is shared, and `lz_fastplus` differs from `lz_balanced` only in
            // the fields the parser reads (`optimal`, `depth`, `long_depth`, `nice_len`,
            // `skip_len`), so both profiles write the same codec 2 payload shape.
            let lp = || match profile {
                Profile::FastPlus => lz_fastplus(),
                _ => lz_balanced(),
            };
            // The token lane is the cheap one and it runs first, so its answer is
            // already in hand: when it had to *store* the block, no LZ parse has ever
            // found anything in it either, and the two-slot optimal parse is the most
            // expensive step in this arm. Ask a 512 KiB slice first. A block the cheap
            // lane did shrink keeps the full pass unconditionally, so the gate can only
            // fire on data that was already going to be stored.
            // The token lane's verdict is NOT a predictor of the parse's: an 8 MiB media
            // block that the 64 KiB window cannot shrink is still worth up to 1.3 MB to a
            // 64 MiB dictionary and an optimal parse. Gating this pass on the token lane
            // measured +0.739 % on the media corpus (176,326,385 -> 177,630,085 B), so the
            // pass is paid unconditionally, as it was before.
            //
            // Both passes are pure functions of `filtered` and the token stream, and the
            // winner is decided by `payload.len()`, so when the writer has a worker to
            // spare they run together instead of queueing (encode-hot 2/2). Same
            // payloads, same `min`, therefore the same archive; with the pool already
            // full the schedule is the serial one below, unchanged.
            // an earlier sweep: the cross-block window. The gate is the shipped one (`history_sample_gain`,
            // a 512 KiB greedy trial on both forms) so a block pays one extra trial, not a
            // second full parse: the primed parse *replaces* the plain one when the gate
            // fires, which is the only shape that fits the pack budget.
            let use_hist = match history {
                Some((id, hist))
                    // The cross-block window stays a `balanced` measurement arm (an earlier sweep): the
                    // speed-band lane never takes one, because the ratio it buys is paid in
                    // decode (BLOCK_FLAG_HISTORY chains the decode), which is the resource
                    // this profile is selling.
                    if profile == Profile::Balanced
                        && filter == FILTER_NONE
                        && !filtered.is_empty()
                        && data.len() <= lz::MAX_DICT_BLOCK
                        && xwin_greedy_gain(&filtered, hist) =>
                {
                    Some((id, hist))
                }
                _ => None,
            };
            let lz_payload = match (&tokenised, use_hist) {
                (Some((tok, one)), None) if knobs.parallel => {
                    let flat = &filtered;
                    let p = lp();
                    std::thread::scope(|s| {
                        let tok_h = s.spawn(|| {
                            let t = if *one {
                                lz::encode_tokenised_words_block_1b(tok, flat.len(), &p)
                            } else {
                                lz::encode_tokenised_words_block(tok, flat.len(), &p)
                            };
                            if t.is_empty() {
                                None
                            } else {
                                Some(t)
                            }
                        });
                        let mut best = lz::encode_block(flat, &p);
                        // `is_empty` is the gate's own flag (see above): a block the
                        // cheap lane had to store must not take a tokenised payload
                        // either, so the second pass' answer is dropped here exactly
                        // as the serial path drops it by never asking.
                        if !best.is_empty() {
                            if let Some(Some(t)) = tok_h.join().ok() {
                                if t.len() < best.len() {
                                    best = t;
                                }
                            }
                        }
                        best
                    })
                }
                _ => {
                    let mut lz_payload = match use_hist {
                        Some((id, hist)) => lz::encode_dict_block(&filtered, &lp(), hist, id),
                        None => lz::encode_block(&filtered, &lp()),
                    };
                    // A gated block has no LZ payload at all, and the tokenised candidate is a
                    // second LZ pass over the same bytes - it cannot say anything the plain pass
                    // did not. `lz_payload.is_empty()` is therefore the gate's own flag, and the
                    // comparison below tests it rather than `0 < fast_payload.len()`, which would
                    // hand an empty payload the win.
                    if let Some((tok, one)) = &tokenised {
                        if !lz_payload.is_empty() {
                            let t = if *one {
                                lz::encode_tokenised_words_block_1b(tok, filtered.len(), &lp())
                            } else {
                                lz::encode_tokenised_words_block(tok, filtered.len(), &lp())
                            };
                            if !t.is_empty() && t.len() < lz_payload.len() {
                                lz_payload = t;
                            }
                        }
                    }
                    lz_payload
                }
            };
            // C2: with the fast lane skipped the decision is LZ against the raw
            // block only; with the lane run it is the original three-way choice
            // (`fast_wins` is false when the lane is skipped, so the `else if`
            // cannot ship an empty payload).
            // an earlier sweep spike: the cross-block window. The writer hands `balanced` a prefix
            // only when `CAT_XWIN` names one. Both parses are priced and the smaller
            // payload wins, because a gate that guesses would have to guess right on
            // every corpus; the point of this build is to measure the ratio and the
            // cost of the prefix before a gate is worth writing.
            let lz_payload = lz_payload;
            let lz_history = use_hist.is_some();
            // Measurement hook (`CAT_BAL_CM=1`), an earlier sweep phase 0b: price one CM pass in
            // `midfast`'s primary lane against `balanced`'s LZ payload on blocks that read
            // as text, and ship whichever is smaller. The two payloads are produced by
            // unmodified encoders and compared by length, so a hooked archive decodes with
            // the shipped reader (the table size is declared in the CM payload's own
            // header) and the hook can never make a block larger than the LZ choice.
            let cm_payload = if profile == Profile::Balanced && bal_cm() && cm_candidate(data) {
                let mut cmp = cm::CmParams::max();
                cmp.mem_bits = cm_mem_bits(Profile::MidFast, data.len());
                let cand = cm::encode_tuned_v11_apm_block(&filtered, &cmp);
                if cand.is_empty() || cand.len() >= lz_payload.len() {
                    Vec::new()
                } else {
                    cand
                }
            } else {
                Vec::new()
            };
            if !cm_payload.is_empty() {
                Encoded {
                    codec: CODEC_CM,
                    filter,
                    payload: cm_payload,
                    reason: Reason::CmWon,
                    history: false,
                    anchor: false,
                }
            } else if !lz_payload.is_empty()
                && lz_payload.len() < data.len()
                && (!fast_lane || lz_payload.len() < fast_payload.len())
            {
                Encoded {
                    codec: CODEC_LZ,
                    filter,
                    payload: lz_payload,
                    reason: Reason::LzWon,
                    history: lz_history,
                    anchor: lz_history && xwin_anchor(),
                }
            } else if fast_wins {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
                    anchor: false,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra => {
            // A history prefix is only usable where the dictionary method allows
            // it: no filter in front (the transform rewrites positions), a block
            // no larger than the method's limit, and a predecessor that shares
            // long runs with this block. The last test is cheap and content-based
            // (24-byte matches in the previous block), because spending the flag
            // on unrelated blocks would cost random access for no ratio.
            let use_history = match history {
                Some((id, hist))
                    if filter == FILTER_NONE
                        && !filtered.is_empty()
                        && data.len() <= lz::MAX_DICT_BLOCK
                        && coverage >= HISTORY_MIN_COVERAGE_PM
                        && history_sample_gain(&filtered, hist) =>
                {
                    Some((id, hist))
                }
                _ => None,
            };
            // Trial order. The DP parse is the most expensive step here, and on text
            // CM beats it anyway, so a candidate block starts with a cheap greedy LZ
            // pass: if CM comes in 10 % under it, the DP parse is skipped, because
            // the price-weighted parse cannot recover 10 %. Measured: tree, enwik8,
            // Silesia, CSV, JSON and logs keep the same ratio while packing 1.5-2x
            // faster (the measurement log §11). A block with a history prefix - a
            // snapshot duplicate - is cheap to parse and keeps the DP path.
            // Non-text blocks only get a CM trial below 4 MiB, because the trial is
            // slow and usually loses on media and archives. Executables are the
            // exception and were being thrown away with it: `cargo.exe` (12.7 MB)
            // measures 3.624 with the wide lane against 3.301 for the LZ path this
            // gate left it to, i.e. 9.8 % of ratio lost to a size check. `ultra`
            // therefore raises the cap to the block size it already allows, which
            // takes the binaries corpus 3.1353 -> 3.4583 for 42 s -> 149 s. `max`
            // keeps the 4 MiB cap: `zpaq -m5` is 3.5971 in 60 s on those binaries, so
            // the dense setting is still dominated there and only makes sense in the
            // profile that puts ratio above speed. `lz_is_decisive` and
            // `lz_is_hopeless` still bound the trial, and the `best.payload`
            // comparison still keeps LZ when LZ is smaller.
            let cm_possible = cm_trial_admitted(data, profile);
            // The greedy pre-pass only pays where CM can win by a wide margin, and
            // that is text: on mixed or binary blocks it would be one more pass over
            // 32 MiB for nothing (media and the executables measured slower).
            let text_candidate = cm_candidate(data);
            let mut cm_payload: Option<Vec<u8>> = None;
            let mut pq_selected = false;
            let mut pq_primed = false;
            let mut cm_primed = false;
            // Did the winning CM payload prime from the anchor rather than the predecessor?
            let mut cm_anchor = false;
            // `None` means "no LZ result at all": on a text block where CM has
            // already beaten the greedy parse by a margin the DP parse cannot
            // recover, the lz_max pass is skipped rather than paid for and thrown
            // away. It was the larger half of a text block's non-CM time.
            // The PAQ lane is an independent pure function of the same bytes, so on the
            // ratio profiles it is started *before* the LZ/CM ladder and joined after it
            // rather than run behind it. That matters because the geometry gives the pool
            // one block per worker on anything below a few hundred megabytes - every
            // corpus in the benchmark is one or two blocks - so a second model pass would
            // otherwise be paid serially, at the sum of the two models. Nothing about the
            // decision changes: the same candidates are compared by the same rule, so the
            // archive is byte-identical to running them one after the other.
            // `max` offers the PAQ lane where it is measured to win: source trees. On
            // 2 MiB slices at 2^26 pq is -2.79 % against the best CM lane on the tree
            // corpus, and +0.6 to +9.0 % on enwik8, json, binaries and silesia - so it is
            // the line-structured signal that decides, and the comparison by size that
            // protects the rest.
            //
            // The decision has two halves and they live in different places. The cheap half,
            // `line_dense_sample`, is one pass over 64 KiB and stays on this thread: a block
            // that fails it must not pay for a worker. The expensive half, the three-encode
            // `pq_trial_worth_it`, used to run *here*, before the ladder started - up to 0.3 s
            // of pure serial latency in front of every line-dense `max` block, and the one
            // part of the decision machinery never overlapped with anything
            // (the earlier notes). It is a pure function of `filtered` and its
            // only reader is the worker that would encode the pass, so it now runs inside
            // that worker and shares the ladder's wall clock.
            //
            // Where the PAQ lane is measured to win outright it *replaces* the CM trial
            // rather than following it. Running both and keeping the smaller is what the
            // first version did, and it cost the sum of the two models per block: a 100 MB
            // enwik8 archive took 141 s against 141 s of model time and came out at
            // 0.71 MB/s, when the whole point was that this lane is also the faster one on
            // a big text block. The `best.payload` comparison below still protects LZ wins,
            // so nothing regresses where the model is the wrong choice.
            let pq_replaces =
                profile == Profile::Ultra && data.len() >= (8 << 20) && prose_like(data);
            // Measurement hook (`CAT_PQ_ALL=<bytes>`): offer the PAQ lane as a candidate on
            // every block of at least that size, behind both of `ultra`'s cheap gates.
            // The comparison below is by size, so forcing the candidate can only ever
            // shrink a block - what the hook prices is how many bytes the two gates
            // (`prose_like` and `line_dense_sample`) are leaving on the table, on corpora
            // where the gate says no. The default (`unset`) is the shipped gate exactly.
            let pq_forced = std::env::var("CAT_PQ_ALL")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .map(|min| profile == Profile::Ultra && data.len() >= min)
                .unwrap_or(false);
            // `ultra` used to offer the lane on every block of 4 MiB or more, which spent a
            // full 1 GiB pass on json, csv, binaries, silesia, logs and versioned - the
            // corpora where this lane loses by +0.7 to +11.8 % (the measurement log §2.41) - for an
            // archive that could not change: ~40 % of a 4-16 MiB block's pack on the ratio
            // profile that is already the slowest. It now asks the same cheap question `max`
            // asks first, and nothing else.
            //
            // `ultra` must *not* also pay the three-encode trial, which is why the worker
            // below asks it only for `max`. That trial decides at 2^20 on a 64 KiB slice,
            // and pq's advantage is its 2^29 tables: on `smallfiles` it rejects the lane
            // although pq is the smaller payload on the real block, and gating on it grew
            // that archive 511,617 -> 517,900 B (+1.23 %).
            //
            // Gating can only ever *suppress* a winner, never change a payload: a block the
            // gate lets through is still compared by size below, so running pq is always
            // size-safe and skipping it is the only way to lose ratio. Hence the narrowest
            // gate that carries evidence, and `pq_replaces` unconditional above.
            let pq_line_dense = line_dense_sample(&filtered);
            let pq_candidate = pq_replaces
                || (matches!(profile, Profile::Max | Profile::Ultra) && pq_line_dense)
                || pq_forced;
            // Measured and parked, and an earlier sweep found out why the PAQ half of that
            // measurement was meaningless: `encode_block_primed` started its loop at the
            // body, so the prefix never trained anything and a "primed" payload differed
            // from a cold one by the six bytes of context it gave the first byte. Repaired
            // (the measurement log §2.33), priming is worth 7.5-8.9 % on enwik8 - and *still* loses
            // to the primed CM lane, by 0.34-0.36 % at half the cost, so the candidate stays
            // off. `pq::encode_block_primed` and `cm::encode_dict_block` remain for whoever
            // finds a data class where the PAQ model's order of magnitude on tables pays.
            // Method 54's prefix path was broken until an earlier sweep - the loop began at the
            // body, so a "primed" payload only ever saw the predecessor's bytes as context
            // and never trained a single table, which is why priming measured as 0.00 %
            // and was written off here as "adjacency is not what `zpaq -m5` is buying".
            // Repaired, a 2 MiB enwik8 block with a 4 MiB tail goes 502,315 -> 464,666 B
            // (7.5 %) and with an 8 MiB tail 457,700 B (8.9 %) - but the primed *CM* lane
            // is 463,112 and 456,079 B on the same slices, so pq stays 0.34-0.36 % behind
            // it at half the cost. Enabling it end to end changed no block's choice on
            // 8 MiB of enwik8 or of executables and cost 52 % of pack on the latter, so it
            // stays off; the fix is what matters, and the measurement log §2.33 has the table.
            let pq_prime: Option<&[u8]> = None;
            let work_meter = crate::archive::progress::current_meter();
            let (lz_payload, lz_history, pq_payload) = std::thread::scope(|s| {
                let pq_join = if pq_candidate {
                    Some(s.spawn(|| {
                        let _guard = crate::archive::progress::enter_meter_opt(work_meter.clone());
                        // The trial that decides whether this pass is worth running, now
                        // on the thread that would run it. `ultra` never paid for it (the
                        // old `&&` short-circuited on the profile first, `pq_candidate`
                        // never consulted it), so it still does not: only `max` asks.
                        // `None` is exactly what `pq_candidate == false` used to produce,
                        // so the set of payloads that reach the comparison is unchanged.
                        if profile == Profile::Max && !pq_trial_worth_it(&filtered) {
                            return None;
                        }
                        let cold = pq::encode_block(&filtered, PQ_MEM_BITS);
                        match pq_prime {
                            Some(hist) => {
                                let warm = pq::encode_block_primed(&filtered, PQ_MEM_BITS, hist);
                                if warm.len() < cold.len() {
                                    Some((warm, true))
                                } else {
                                    Some((cold, false))
                                }
                            }
                            None => Some((cold, false)),
                        }
                    }))
                } else {
                    None
                };
                let (lz, hist) = match use_history {
                    Some((id, hist)) => (
                        Some(lz::encode_dict_block(&filtered, &lz_max(), hist, id)),
                        true,
                    ),
                    // ---------------------------------------------------------------
                    // An earlier sweep buildB (`CAT_MID_SPEED=gate|both`): the DP content gate.
                    //
                    // Shipped order is `greedy -> (CM) -> maybe DP` for a *text* block and
                    // `DP -> CM` for every other block, so on anything `cm_candidate` calls
                    // non-text the 8-25 % DP parse is paid before the thing that usually
                    // wins has even been priced. the earlier notes §1.2 measures how often
                    // that can pay: at `mid` the LZ lane wins **41,228 B of a 52.3 MB**
                    // pooled archive (0.079 %, all of it `versioned`), while CM takes
                    // >= 99.2 % of every corpus. So the order is reversed here for *every*
                    // block - one cheap greedy probe, then the CM trial, then the DP parse
                    // only where its measured 8-15 % recoverable gain could still overtake
                    // CM. A block the probe cannot shrink to 98 % is still hopeless
                    // (`lz_is_hopeless` below) and still skips both expensive passes.
                    // An earlier sweep buildB (`CAT_MID_SPEED=cm`): CM-only. The LZ lane is kept on the
                    // two classes it wins (see `mid_cm_only`) and not paid for elsewhere.
                    None if cm_possible
                        && matches!(profile, Profile::Mid | Profile::MidFast)
                        && mid_cm_only() =>
                    {
                        let fast_decisive = !fast_payload.is_empty()
                            && fast_payload.len().saturating_mul(20) < data.len();
                        let fast_hopeless =
                            fast_payload.len().saturating_mul(100) >= data.len() * 98;
                        if fast_hopeless {
                            // Already-coded data: no CM pass reaches it either, so neither
                            // expensive lane is run and the block keeps the token lane.
                            (None, false)
                        } else if fast_decisive {
                            // A copy of data the archive holds (`versioned`'s snapshots).
                            (
                                Some(lz::encode_block(&filtered, &lz::LzParams::greedy())),
                                false,
                            )
                        } else {
                            let mut cmp = cm::CmParams::max();
                            cmp.mem_bits = cm_mem_bits(profile, data.len());
                            let (cm_try, cm_warm, cm_anch) = cm_dense_payload(
                                profile,
                                data,
                                &filtered,
                                &cmp,
                                filter,
                                history,
                                knobs.level,
                                knobs.cm_tables,
                            );
                            cm_primed |= cm_warm;
                            cm_anchor = cm_anch;
                            cm_payload = Some(cm_try);
                            (None, false)
                        }
                    }
                    None if cm_possible && profile == Profile::Mid && mid_gate() => {
                        let greedy = lz::encode_block(&filtered, &lz::LzParams::greedy());
                        let greedy_decisive = greedy.len().saturating_mul(20) < data.len();
                        let greedy_hopeless = greedy.len().saturating_mul(100) >= data.len() * 98;
                        if greedy_decisive || greedy_hopeless {
                            // 20:1 already (a duplicate page) or not 98 % (already coded
                            // data): no CM pass reaches either, so the probe is the answer.
                            (if greedy_decisive { Some(greedy) } else { None }, false)
                        } else {
                            let mut cmp = cm::CmParams::max();
                            cmp.mem_bits = cm_mem_bits(profile, data.len());
                            // The DP∥CM arm: the parse has to start before the CM trial's
                            // size is known, so it is spawned optimistically and discarded
                            // afterwards when the gate turns it down. A block that keeps it
                            // pays `max(CM, DP)` instead of `CM + DP`.
                            let dp_join = if mid_s2() {
                                let f = &filtered;
                                Some(s.spawn(move || lz_ratio_parse(profile, f)))
                            } else {
                                None
                            };
                            let (cm_try, cm_warm, cm_anch) = cm_dense_payload(
                                profile,
                                data,
                                &filtered,
                                &cmp,
                                filter,
                                history,
                                knobs.level,
                                knobs.cm_tables,
                            );
                            cm_primed |= cm_warm;
                            cm_anchor = cm_anch;
                            let decided = cm_try.len() < greedy.len();
                            // The gate. `greedy <= CM * (1 + g)` is the only case where the
                            // DP parse can still win the block, because DP beats greedy by at
                            // most `g` percent.
                            let dp_could_win = greedy.len().saturating_mul(100)
                                <= cm_try.len().saturating_mul(100 + dp_max_gain_pct());
                            let dp_out = match dp_join {
                                Some(j) => {
                                    let d = j.join().ok();
                                    if dp_could_win {
                                        d
                                    } else {
                                        None
                                    }
                                }
                                None => {
                                    if dp_could_win {
                                        Some(lz_ratio_parse(profile, &filtered))
                                    } else {
                                        None
                                    }
                                }
                            };
                            cm_payload = Some(cm_try);
                            let _ = decided;
                            (dp_out.or(Some(greedy)), false)
                        }
                    }
                    None if text_candidate && cm_possible => {
                        let greedy = lz::encode_block(&filtered, &lz::LzParams::greedy());
                        if greedy.len().saturating_mul(20) > data.len() {
                            let mut cmp = cm::CmParams::max();
                            cmp.mem_bits = cm_mem_bits(profile, data.len());
                            let (cm_try, cm_warm, cm_anch) = cm_dense_payload(
                                profile,
                                data,
                                &filtered,
                                &cmp,
                                filter,
                                history,
                                knobs.level,
                                knobs.cm_tables,
                            );
                            cm_primed |= cm_warm;
                            // CM has to be ahead by more than the DP parse can recover
                            // (the same 10 % the greedy pre-pass is built around, plus a
                            // margin) before the full LZ pass is skipped.
                            let decisive =
                                cm_try.len().saturating_mul(100) < greedy.len().saturating_mul(88);
                            let decided = cm_try.len() < greedy.len();
                            cm_payload = Some(cm_try);
                            cm_anchor = cm_anch;
                            if decided && decisive {
                                (None, false)
                            } else if decided {
                                (Some(greedy), false)
                            } else {
                                (Some(lz_ratio_parse(profile, &filtered)), false)
                            }
                        } else {
                            (Some(lz_ratio_parse(profile, &filtered)), false)
                        }
                    }
                    None => (Some(lz_ratio_parse(profile, &filtered)), false),
                };
                let pqv = pq_join.and_then(|j| j.join().ok()).flatten();
                (lz, hist, pqv)
            });
            let lz_payload = lz_payload.unwrap_or_default();
            // An absent candidate is not a zero-length payload: the token lane is off for
            // `midfast` (and for `balanced`'s arm since an earlier sweep), and the CM-only path returns
            // an empty LZ result on a block it declines. Comparing against that empty vec
            // let *nothing* win the ladder and shipped a 353-byte archive for 2.8 MB, so
            // every comparison below treats "empty" as "not offered" (`usize::MAX`).
            // `mid`/`max` always run the token lane, which is why this had never fired.
            let fast_offered = !fast_payload.is_empty();
            let mut best = if !lz_payload.is_empty()
                && (!fast_offered || lz_payload.len() < fast_payload.len())
            {
                Encoded {
                    codec: CODEC_LZ,
                    filter,
                    payload: lz_payload,
                    reason: Reason::LzWon,
                    history: lz_history,
                    anchor: anchored && lz_history,
                }
            } else {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
                    anchor: false,
                }
            };
            // CM is the ratio lane. The trial is bounded and measured: text and
            // record blocks, blocks small enough that the trial costs little, and
            // any block that is at least 60 % printable. The last rule is what
            // catches Silesia's mixed 32 MiB blocks: with the old 88 %-printable /
            // zero-NUL gate they skipped CM and stopped at 4.193, while the trial
            // reaches 4.489 (and beats 7-Zip/xz there). Media (29 % printable) and
            // executables (36 %) still skip it, where CM loses and the trial costs
            // minutes. Both payloads name their model and memory in the method
            // byte, so the decoder needs no caller constant.
            //
            // A block that LZ has already taken beyond 20:1 is a copy of data the
            // archive holds (a duplicate snapshot, a repeated record page). No CM
            // model reaches 20:1 on anything, so the trial can only cost time
            // there: versioned packed 6 of its 7 blocks through a CM trial that
            // lost by two orders of magnitude.
            // A probe that did not run cannot answer: with the token lane off, `best` is
            // an empty placeholder, and `0 * 20 < data.len()` reads as "20:1, a copy of
            // data the archive holds" for *every* block - which skipped the CM trial on
            // all of them (json lost 12,254 B that way, measured before this guard).
            let lz_is_decisive =
                !best.payload.is_empty() && best.payload.len().saturating_mul(20) < data.len();
            // A block the LZ pass could not shrink to 98 % is incompressible
            // (media containers, random data, encrypted payloads). CM reaches
            // ~1.00 on those too, never 0.9, so the trial is pure cost: the media
            // corpus held 2.758 at 104 s before this guard and 151 s with the
            // wider V5 model, for byte-identical output.
            let lz_is_hopeless = !best.payload.is_empty()
                && best.payload.len().saturating_mul(100) >= data.len() * 98;
            // Everywhere else the lane is *added* as one more candidate, because the
            // content gate that decides `pq_replaces` is a proxy and a proxy can be
            // wrong: it excludes Silesia's mixed blocks, every source tree, and every
            // BCJ-filtered executable - and CM+BCJ beats the LZ path on every executable
            // measured. As a candidate it can only help: the smaller payload wins, and a
            // block keeps its CM result when the PAQ lane is worse on it.
            let pq_extra = (matches!(profile, Profile::Max | Profile::Ultra)
                && pq_line_dense
                && !pq_replaces
                && !lz_is_decisive
                && !lz_is_hopeless)
                || (pq_forced && !pq_replaces);
            if cm_payload.is_none()
                && cm_possible
                && !lz_is_decisive
                && !lz_is_hopeless
                && !pq_replaces
            {
                // Text blocks take the text path: model V4, adaptive counters,
                // text-tuned rates, and a 2^26 counter table. The table raises
                // enwik8 4.315 -> 4.469 and Silesia 4.193 -> 4.471.
                // 2^27 was re-measured (an earlier sweep) and is *not* the point: at `max` on
                // whole corpora it buys enwik8 21,601,210 -> 21,426,655 (-0.81 %),
                // binaries -0.86 %, tree -0.23 %, json -0.06 %, and costs +41, +25, +12
                // and +7 % of pack plus twice the counter memory. The pack cost is
                // contention, not work: a single-threaded `cmprobe` on an 8 MiB slice is
                // as fast at 2^27 as at 2^26 (29.0 s against 33.3 s on enwik8), so the
                // loss appears only once the pool runs several large tables at once.
                // The trade stays available through `CAT_CM_BITS=27`.
                let mut cmp = cm::CmParams::max();
                cmp.mem_bits = cm_mem_bits(profile, data.len());
                let (try_payload, try_warm, try_anch) = cm_dense_payload(
                    profile,
                    data,
                    &filtered,
                    &cmp,
                    filter,
                    history,
                    knobs.level,
                    knobs.cm_tables,
                );
                cm_primed |= try_warm;
                cm_anchor = try_anch;
                cm_payload = Some(try_payload);
            }
            // The crossover is measured per block on enwik8: 8 MiB 4.517 at 0.689 MB/s
            // against the CM lane's 4.431 at 0.492, 16 MiB 4.577 against 4.487, 32 MiB
            // 4.645 against 4.567 - the PAQ lane is denser *and* faster from 8 MiB up.
            // Below that its 1 GiB of tables warm up too slowly to pay on average: a
            // 4 MiB block came out 1.8 % denser and 1.7x slower, which on a ratio
            // profile is a trade worth offering as a candidate and not as a default.
            if let Some((pq_try, pq_warm)) = pq_payload {
                if !pq_try.is_empty() && (pq_replaces || pq_extra) {
                    let smaller = match &cm_payload {
                        Some(c) => pq_try.len() < c.len(),
                        None => true,
                    };
                    if smaller {
                        cm_payload = Some(pq_try);
                        pq_selected = true;
                        pq_primed = pq_warm;
                    }
                }
            }
            if let Some(cm_try) = cm_payload {
                if !cm_try.is_empty()
                    && (best.payload.is_empty() || cm_try.len() < best.payload.len())
                {
                    best = Encoded {
                        codec: if pq_selected { CODEC_PQ } else { CODEC_CM },
                        filter,
                        payload: cm_try,
                        reason: if pq_selected {
                            Reason::PqWon
                        } else {
                            Reason::CmWon
                        },
                        history: if pq_selected { pq_primed } else { cm_primed },
                        anchor: cm_anchor,
                    };
                }
            }
            if best.payload.is_empty() || best.payload.len() >= data.len() {
                Encoded::stored(data, Reason::StoredIncompressible)
            } else {
                // A payload whose filter changed the block's length declares what the codec
                // *produced*, which the reader cannot derive from `raw_len` the way ids 7 and 8
                // derive theirs. One varint in front of the payload states it, inside the block
                // and inside `stored_len` (so the stored digest covers it), and the writer sets
                // `BLOCK_FLAG_TRANSFORM_LEN` for exactly these ids. No other filter carries a
                // prefix. The two ids are on opposite sides of `raw_len` - id 12's transformed
                // block is shorter, id 11's container longer - and the field states the length,
                // not a delta, so one arm covers both.
                if carries_transform_len(best.filter) && !best.payload.is_empty() {
                    best.payload = frame_transformed_payload(best.payload, filtered.len());
                }
                best
            }
        }
    }
}

/// Bytes the block's *primary* CM candidate would take on `bytes` - one model pass, used
/// only to price two filters against each other (`ultra`'s BCJ2 vote).
///
/// It mirrors the first candidate `cm_dense_payload` spawns for the ratio profiles, and it
/// is deliberately not a second candidate set: the caller compares two prices with the same
/// lane, so a lane that is merely close to the eventual winner is enough. A lane change in
/// `cm_dense_payload` that is not mirrored here cannot change a payload - only which of two
/// filters gets priced for the full ladder.
fn cm_primary_price(profile: Profile, data: &[u8], bytes: &[u8]) -> usize {
    let mut cmp = cm::CmParams::max();
    cmp.mem_bits = cm_mem_bits(profile, data.len());
    if !cm_candidate(data) {
        let mut wide = cm::CmParams::wide();
        wide.mem_bits = cmp.mem_bits;
        return cm::encode_wide_best(
            bytes,
            &wide,
            profile == Profile::Ultra,
            profile == Profile::Ultra,
        )
        .len();
    }
    let dense_text = matches!(profile, Profile::Max | Profile::Ultra) && digit_pct(data) <= 5;
    let big_match = data.len() >= (8 << 20);
    if dense_text {
        if big_match {
            cm::encode_tuned_v20_pair_bm_block(bytes, &cmp).len()
        } else {
            cm::encode_tuned_v20_pair_block(bytes, &cmp).len()
        }
    } else {
        cm::encode_tuned_v11_apm_block(bytes, &cmp).len()
    }
}

/// One model pass on `bytes`, exposed so the measurement probes can price a
/// candidate transform with the same lane the `ultra` filter votes compare on.
///
/// It is [`cm_primary_price`] and nothing else: no path in the crate calls it, so it cannot
/// change an archive byte. The probes that use it are a measurement probe (any file or
/// slice through every candidate a vote considers), a measurement probe (a transform's
/// configurations against the raw block) and a measurement probe (whether a block can
/// reach a vote at all, which is a different question from whether the vote would accept it).
pub fn price_primary(profile: Profile, data: &[u8], bytes: &[u8]) -> usize {
    cm_primary_price(profile, data, bytes)
}

/// The dense (CM) candidate for one block: the text lane on text-like blocks, the wider
/// binary tournament otherwise.
///
/// `max` and `ultra` are the ratio profiles, so on digit-light text they take the
/// pair-counter model (V20); `mid` keeps the faster V11 lane because that is what its name
/// promises. Measured on canterbury the pair lane is the first configuration that beats
/// `zpaq -m5` on ratio *and* speed: see the measurement log 34.3.
///
/// `ultra` asks both counter schemes and keeps the smaller. The digit gate is a proxy for
/// "which counter wins on this block", and the measurements behind it are not unanimous -
/// the pair lane is +3.87 % on canterbury, +1.50 % on logs and +0.88 % on csv but -0.28 %
/// on json - yet the gate sends logs and csv to the other side of that trade. A trial is
/// exact, cannot make an archive larger, and costs one more model pass on the one profile
/// that exists to spend it.
/// How much of the predecessor the ratio lane may prime a block's model with: 16 MiB.
///
/// The payload declares the tail it used (`METHOD_CM_DICT_PAIR`), so this is an encoder
/// policy, not a format limit. It is bounded because a primed block's *decoder* runs the
/// model over the tail before it decodes anything, so the tail is decode time that buys
/// ratio. Measured on 16 MiB blocks of enwik8 at `ultra`, against the same archive with no
/// priming (7,230,830 B, verifying in 117.9 s at a 4 MiB tail):
///
/// | tail | archive | vs cold | verify |
/// |---|---|---:|---:|
/// | 4 MiB | 7,170,146 | −0.839 % | 117.9 s |
/// | 16 MiB (the whole predecessor) | **7,125,036** | **−1.463 %** | 161.8 s |
///
/// And on 8 MiB blocks, where the whole predecessor is 8 MiB: 2 MiB −1.22 %, 4 MiB
/// −1.64 %, 8 MiB −2.10 % - monotone, with diminishing returns, so the cap is set where
/// the warm-up would otherwise start to rival decoding the block itself.
pub(crate) const PRIME_TAIL_MAX: usize = 16 << 20;

/// `anchor_for` and the `anchor` argument on [`encode_with_history`] are what a block
/// would need to prime from the archive's first block at `max`; the mechanism is measured
/// and declined there (the measurement log §2.111), so only `ultra` uses the anchor.

/// Smallest block `max` will prime at: 32 MiB.
///
/// The chain a primed block creates is as long as the archive has blocks, so the same
/// mechanism is cheap on a few big blocks and ruinous on many small ones - measured x9.3 on
/// verification for a twelve-block 100 MB archive. `ultra` ignores this because it exists to
/// spend, and its own 64 MiB geometry clears the threshold anyway; `max` keeps its 8 MiB
/// blocks independent and gets the feature only when the caller asks for blocks this size.
const PRIME_MIN_BLOCK: usize = 32 << 20;

/// Bytes the non-CM parts of one block in flight hold: the fixed engine cost, the raw
/// block and its filtered copy. Same figure the writer charged before, kept as one
/// constant so the plan and `seal_block` cannot drift.
pub const BLOCK_FIXED_BYTES: u64 = 136 << 20;

/// Bytes one CM candidate holds for a block of `len` at `profile`'s table size.
pub fn cm_one_bytes(profile: Profile, len: usize) -> u64 {
    let bits = cm_mem_bits(profile, len);
    let big = matches!(profile, Profile::Max | Profile::Ultra) && len >= (8 << 20);
    cm::candidate_bytes(bits, big, true)
}

/// How many CM candidates the profile offers per block, and what they hold together.
///
// `ultra` runs the columnar dated-table lane (95) where a table's date column is
// monotone *and* a whole field, the line-column family (82, 83, 84, 88, 89, 91, 92,
// 94 and 96) wherever the line-column trial asks, the line-pair lane (78) and its
// continuing-match twin (80) always, its
// second-layer twin (81) on big blocks, the bucketed pair (85 on blocks of 8 MiB and
// up, 86 below - one of the two, never both), the timestamp delta lanes (79 and its
// digit-plane sibling 90, on the same gate) where every line of the block is stamped,
// the record-date lane (87) where a table's date column is monotone, and the column
// lane (71) where its slice trial asks. The charge below is an upper bound: every gated
// lane is counted as if it ran.
/// `max` runs two (`cm_dense_payload`'s shorter arm), the primary lane being a pair
/// lane whenever the block looks dense. `mid` runs two only when `CAT_MID_EFFORT` puts it
/// back on the second pass; at the shipped effort it runs one, and it is charged one
/// (the earlier notes section 2a). The counts are the *candidate set*, not
/// the peak concurrency - that is the planner's job. An earlier sweep raised `ultra` from 7 to 8 by
/// adding
/// method 82, the line lane with the column contexts and the second first-layer mixer,
/// which is a `t_pair` lane; an earlier sweep took it to 11, an earlier sweep to 12 with the bucketed
/// match model (85/86), an earlier sweep to 13 with method 89 (83 plus the bucket, the second
/// mixer layer, the sparse pair and the 16-bit indirect history), rounds 15-16 to 16 with
/// methods 84, 88 and 87, an earlier sweep to 19 with the digit-plane timestamp lane (90), 84's
/// lane plus the long contexts (91) and the record-date lane (87) they sit beside, an earlier sweep
/// to 20 with the agreement stage (92), an earlier sweep to 22 with the log-template lane (93) and
/// 91's lane under a finer slot (94), and 23 to 24 with the JSON name-id lane (96). The
/// number returned is one larger than the lanes, because 85 and 86 are the two arms of a
/// single slot and the charge counts both.
/// An earlier sweep priced a twentieth (88 plus a match-length SSE stage) and did not keep it: it
/// moved no corpus, and the switch bit is retired. The twentieth that did ship is method
/// 92, 91's lane plus the agreement stage (`exp4` bit 6) - also one pair lane, and the
/// *second* id to allocate `t_long`. An earlier sweep ships two more: method 93, a log-template
/// body transform that allocates nothing, and method 94, 91's lane with that table's slot
/// grown from two bytes to four so its visit count keeps counting to 255 instead of
/// freezing at fifteen. All three long-context ids hold the same table and only one of
/// them runs per block, so the charge below prices it **once**, at the wider 16 MiB - not
/// twice, and not once per id.
///
/// An earlier sweep adds two. The twenty-fifth is method 97 - 92's lane plus the causal x86-64
/// role context, one pair lane, no table of its own beyond the shared `t_long` (an earlier sweep
/// own twenty-fourth is method 96, the JSON name-id lane, which is 94's model over a body
/// whose member names are one byte each and holds no table beyond the shared one). The
/// twenty-sixth is method 98, 92's lane at 2^28, the one candidate whose counter table is
/// wider than the rest (1 GiB against 512 MiB, 1.09 GiB of declared decoder memory against
/// 0.55), and the twenty-seventh is method 99, 97's lane at that same width. **Two** ids
/// may now declare 2^28, so both this charge and `wave_cost` price a wave as holding two
/// wide tables and `allow - 2` narrow ones: a batch is `allow` candidates drawn from the
/// set, and 98 and 99 can be in it together. Charging one wide lane would under-state the
/// plan by 512 MiB.
fn cm_candidate_count(profile: Profile) -> usize {
    // `midfast` runs exactly one candidate: its effort is pinned below, and the count is
    // what the pool plan charges memory for, so promising two would reserve a table the
    // profile never allocates.
    if profile == Profile::MidFast {
        return 1;
    }
    let n = match profile {
        Profile::Ultra => 29,
        Profile::Max => 2,
        // `mid` has shipped `CAT_MID_EFFORT=1` since an earlier sweep (`mid_effort_hook`, below),
        // and at effort 1 `run_alt` is false, so a block runs **one** CM pass - the V11
        // two-byte lane. Charging the two-candidate set for one pass reserved a pair table
        // the profile never allocates: 560 MiB of an 8 MiB block where 292 is held, which
        // held the pool to 7 blocks of a 24-thread box (the earlier notes
        // section 2a). The hook is *read* rather than assumed, so `CAT_MID_EFFORT=2/3`
        // still gets the two-candidate charge its two live tables need - an under-charged
        // A/B arm would hold memory the pool had not promised. An earlier sweep measured exactly
        // this charge (`CAT_MID_CMN=1`) as byte-identical on all nine pool corpora and
        // 1.36x faster; it shipped as the `midfast` profile rather than as a fix to `mid`
        // (the earlier notes section 8b, the earlier notes row "midfast at a 2^26
        // cap"), so the defect this line removes had stayed live in `mid`.
        Profile::Mid if mid_effort_hook(profile) == Some(1) => 1,
        Profile::Mid => 2,
        _ => 1,
    };
    // An earlier sweep buildB: `CAT_MID_CMN=1` drops `mid`'s second CM model candidate. It is the
    // only lever left with the magnitude `mid` needs (+40 % pooled), because one CM
    // pass is ~35 % of a mid block's codec CPU (the earlier notes §2.3: an extra pass
    // costs +35.1 % on canterbury) and the LZ lane the CM-only arm removes is only
    // 11-22 % (interleaved A/B, this round). Ratio cost is measured, not assumed.
    //
    // At the shipped effort (1) the count above is already 1, so this lever is a no-op for
    // the charge and for the work; it still bites at `CAT_MID_EFFORT=2/3`, which is the A/B
    // it was built for. It can only *lower* the count (`min(n)`), never raise it past what
    // the effort will run.
    if profile == Profile::Mid {
        static V: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let m = match V.load(std::sync::atomic::Ordering::Relaxed) {
            0 => {
                let v = std::env::var("CAT_MID_CMN")
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(n);
                let stored = if v == 0 { n.max(1) } else { v };
                V.store(stored, std::sync::atomic::Ordering::Relaxed);
                stored
            }
            v => v,
        };
        // Only an explicit request below the shipped count may lower it; `max` keeps
        // its two and `ultra` its twenty-nine.
        if std::env::var_os("CAT_MID_CMN").is_some() {
            return m;
        }
    }
    n
}

fn cm_wave_bytes(profile: Profile, len: usize) -> u64 {
    let bits = cm_mem_bits(profile, len);
    let big = matches!(profile, Profile::Max | Profile::Ultra) && len >= (8 << 20);
    // One candidate, and it is the **plain** V11 slot - not the pair.
    //
    // `primary()` takes the pair branch only under `dense && big_match`, and `dense_text`
    // requires `Max | Ultra` (`:3068`), so a `midfast` block always runs
    // `encode_tuned_v11_apm_block`: a two-byte slot per context. Charging a pair priced
    // 76 MiB for a 44 MiB table at the 2^24 cap and held the pool's window at 17 blocks
    // where 20 fit (the earlier notes section 2b). `wave_cost`'s `mid` arm
    // below already prices this same lane as a single slot, which is the crate's own
    // statement of what it holds.
    if profile == Profile::MidFast {
        return cm::candidate_bytes(bits, big, false);
    }
    match cm_candidate_count(profile) {
        // The twenty-six: V20-pair, V11, V24-pair, second layer, line-indirect, line-pair
        // (78), line-pair with the continuing match model (80), second layer with the same
        // model (81, big blocks only), the bucketed line-pair lane (85 or 86, exactly one
        // of the two per block), line-column (82), line-column with the continuing match
        // model (83), that lane with the two wider switches (84), the same lane with the
        // per-context learning-rate schedule (88), 83 with the bucket/layer/sparse/ind16
        // stack (89), the record-date lane (87), 84's lane with the long contexts (91), the
        // column lane (71) and the three timestamp lanes on the same gate - the delta field
        // (79), the delta lane (90) and 90's lane over a template model of its body (93),
        // the same line-column lane with the agreement stage (92), again under a finer slot
        // in the table its dedicated context reads (94), the columnar dated-table lane
        // (95), which is 82's model and 82's switches over a different body, the JSON
        // name-id lane (96), which is 94's model and 94's switches over a body whose member
        // names are one byte each, the x86-role lane (97), which is 94's lane again with the
        // causal instruction sweep as one more context, and 92's lane under the one table
        // only a method byte may widen (98), which is charged at its own 2^28 size.
        //
        // Twenty-three hold the 32-bit pair slot; the three plain-table lanes are V11,
        // line-indirect and the column lane, and the gated lanes run only where their trial
        // fires - charged here as if they always did, which is the conservative side of a
        // memory bound. 79, 90 and 93 share `logts::worth_it`, so a block that reaches one
        // reaches all three. Methods 91, 92, 94, 95, 96 and 97 are the six pair lanes that
        // allocate a table of their own on top of the counter table: `t_long`, which 94's
        // finer slot doubles from 8 MiB to 16. Exactly one of them runs per block, so the
        // table is charged once and at the wider 16 MiB: a block that ends up on 91, 92 or 95
        // is priced as if it held 94's table, which is the conservative side, and 94, 96 and
        // 97, which share it, are priced at what they really allocate.
        29 => {
            // The same set plus 101, 97's lane with the one second-order instruction
            // context `exp4` had a bit left for: **twenty-three** narrow pair lanes, three
            // plain ones, and still three wide ones (98, 99, 100). 101 declares 2^27 like
            // its parent and allocates no table of its own - its slot reads the counter
            // table every pair lane already holds - so the only thing it adds to the charge
            // is one more pair lane. Its one extra mixer input (131,072 B on 32,768
            // contexts) is inside `MIXER_BYTES_MAX`, which `candidate_bytes` already
            // charges as a ceiling.
            23 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits.saturating_add(1), big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        28 => {
            // The same set plus 100, 98's lane with the learning-rate schedule: still
            // twenty-two narrow pair lanes and three plain ones, and now **three** wide
            // ones (98, 99, 100), because a third id may declare 2^28. One of the three
            // runs per block, but `wave_cost` has to assume the widest batch a plan can
            // hold, so all three are charged.
            //
            // Kept so a tree that carries 97/98/99/100 but not yet 101 is priced exactly as
            // well as one that carries all five.
            22 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits.saturating_add(1), big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        27 => {
            // The same set plus 99, 97's lane at 2^28: twenty-two narrow pair lanes, the
            // two wide ones, three plain, and the shared 16 MiB `t_long` once.
            22 * cm::candidate_bytes(bits, big, true)
                + 2 * cm::candidate_bytes(bits.saturating_add(1), big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        26 => {
            // The same set without 99: twenty-two pair lanes, 98's 2^28 lane as its own
            // charge, three plain ones, the long table once at 16 MiB. Kept so a tree that
            // carries 97 and 98 but not yet 99 is priced exactly as well as one that
            // carries all three.
            22 * cm::candidate_bytes(bits, big, true)
                + cm::candidate_bytes(bits.saturating_add(1), big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        25 => {
            // The same set without 98: twenty-two pair lanes, three plain ones, the long
            // table once at 16 MiB. Kept so a tree that carries 97 but not yet 98 is priced
            // exactly as well as one that carries both.
            22 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        24 => {
            21 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        23 => {
            20 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES_FINE
        }
        20 => {
            17 * cm::candidate_bytes(bits, big, true)
                + 3 * cm::candidate_bytes(bits, big, false)
                + cm::LONG_TABLE_BYTES
        }
        17 => 14 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        16 => 13 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        14 => 11 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        11 => 8 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        8 => 5 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        7 => 4 * cm::candidate_bytes(bits, big, true) + 3 * cm::candidate_bytes(bits, big, false),
        6 => 4 * cm::candidate_bytes(bits, big, true) + 2 * cm::candidate_bytes(bits, big, false),
        5 => 3 * cm::candidate_bytes(bits, big, true) + 2 * cm::candidate_bytes(bits, big, false),
        2 => cm::candidate_bytes(bits, big, true) + cm::candidate_bytes(bits, big, false),
        _ => cm::candidate_bytes(bits, big, false),
    }
}

/// What the pool may run at once: how many blocks in flight, how many candidate passes
/// each, and what one block therefore costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPlan {
    pub window: usize,
    pub cm_tables: usize,
    pub per_block: u64,
}

/// Divide `budget` between blocks in flight and CM candidates, for the profiles that
/// offer more than one candidate.
///
/// The old charge per block was a constant that priced the candidate set at 2 bytes per
/// slot; the shipped pair lanes allocate four, and `ultra` runs nine candidates where the
/// constant counted four, so the pool admitted 2-3x the memory the budget named. This
/// picks the (window, allow) pair that maximises the number of candidate passes actually
/// in flight - `window * allow`, capped by `slots` and by the thread count - subject to
/// `window * per_block <= budget`, and charges exactly what that plan can hold.
///
/// It is pure and deterministic, so the archive cannot depend on it: every candidate is
/// still run and compared by length.
pub fn plan_pool(profile: Profile, block_size: usize, threads: usize, budget: u64) -> PoolPlan {
    // The timestamp lane builds the transformed body once, before its pass, and holds it
    // for the length of that pass: one more block's worth of bytes, on the one profile
    // that offers the lane. Charged rather than assumed, for the same reason the
    // candidate set is: `seal_block` reserves what this says.
    let fixed = BLOCK_FIXED_BYTES
        + 2 * block_size as u64
        + if profile == Profile::Ultra {
            block_size as u64
        } else {
            0
        };
    let max_c = cm_candidate_count(profile);
    let one = cm_one_bytes(profile, block_size).max(1);
    if max_c <= 1 {
        // Nothing to serialise: one candidate, so the window is the whole story.
        return PoolPlan {
            window: ((budget / (fixed + cm_wave_bytes(profile, block_size)).max(1)) as usize)
                .max(1)
                .min(threads.saturating_mul(2).max(1)),
            cm_tables: 1,
            per_block: fixed + cm_wave_bytes(profile, block_size),
        };
    }
    // A block must be able to hold at least one candidate, or the window would be sized
    // for a plan that cannot run.
    let widest = (budget / (fixed + one).max(1)).max(1) as usize;
    let w_max = widest.min(threads.saturating_mul(2).max(1)).max(1);
    let mut best = PoolPlan {
        window: 1,
        cm_tables: 1,
        per_block: fixed + wave_cost(profile, block_size, 1),
    };
    let mut best_in_flight = 0usize;
    for w in 1..=w_max {
        for allow in 1..=max_c {
            // What `w` blocks running `allow` passes each actually hold together.
            let cost = fixed + wave_cost(profile, block_size, allow);
            if (w as u64) * cost > budget {
                // Infeasible; a wider window or a bigger `allow` only costs more, so
                // the rest of this inner loop is too - but `allow` ascends, and the
                // next `allow` is dearer than this one, so skip only the remainder.
                continue;
            }
            let in_flight = (w * allow).min(threads.max(1));
            if in_flight > best_in_flight {
                best_in_flight = in_flight;
                best = PoolPlan {
                    window: w,
                    cm_tables: allow,
                    per_block: cost,
                };
            }
        }
    }
    best
}

/// Bytes the block's `allow` candidate passes hold together.
///
/// The plan prices every pass as a *pair* lane - a 32-bit slot per context, twice the
/// footprint of the plain counter table - because one of `mid`'s two candidates is one.
/// Its other candidate is not: `mid`'s primary is always the two-byte V11 lane
/// (`dense_text`, which is what switches the primary to a pair slot, requires `max` or
/// `ultra`), so a `mid` block holds one 268 MiB pair lane and one 140 MiB single-slot
/// lane, and was charged 2 x 268. The charge is what the pool promises and what
/// `seal_block` reserves, so over-pricing it is not a safety margin: it is stalled cores.
/// Measured on this tree at -T 24, `mid` planned `window 6 x 2 passes = 12` on a box with
/// 12 physical cores and 24 logical ones, where the same budget holds 7 blocks.
///
/// Deliberately *not* generalised. `max` really does run two pair lanes on the prose
/// blocks that take the second mixer layer, and `ultra`'s figure is load-bearing for peak
/// memory (the earlier notes and the comment on `per_block_bytes`: 4,518 MiB peak
/// against a 4 GiB budget before that charge was priced at 5 passes). Both keep the old
/// arithmetic, so the only profile whose plan moves is `mid`, whose set is exact.
fn wave_cost(profile: Profile, block_size: usize, allow: usize) -> u64 {
    let pair = cm_one_bytes(profile, block_size).max(1);
    if profile == Profile::Mid && allow >= 2 {
        let bits = cm_mem_bits(profile, block_size);
        return pair + cm::candidate_bytes(bits, false, false);
    }
    // `ultra` offers **three** candidates (methods 98, 99 and 100) that hold a counter
    // table one bit wider than the rest, and `allow` passes run at once, so the widest set
    // of `allow` passes contains all three of them: `(allow - 3)` pairs plus the three 2^28
    // ones. Charging `allow` pairs would price the wave at half of what it can hold,
    // charging one pair would price it at what it holds only when no wide lane is in the
    // batch, and charging two wide lanes - which was right while 98 and 99 were the only
    // ids that could declare 2^28 - under-states a batch that holds all three by 512 MiB.
    if profile == Profile::Ultra {
        let big = block_size >= (8 << 20);
        let huge = cm::candidate_bytes(
            cm_mem_bits(profile, block_size).saturating_add(1),
            big,
            true,
        );
        // A batch of one holds one wide lane, of two holds two, and of three or more holds
        // all three, so the wide term is `min(allow, 3)` and the narrow one is the rest.
        let wide = allow.min(3) as u64;
        return pair * (allow as u64 - wide) + wide * huge;
    }
    pair * allow as u64
}

/// How much of the CM candidate set a level asks for.
///
/// The ratio lanes used to run the whole set on every block whatever the level said, so
/// the only way to spend less time was to drop to a cheaper profile entirely. Level 0-4
/// now runs the primary lane alone, 5-7 adds the one alternative lane the block's own
/// shape calls for, and 8-9 (and no level at all) runs everything.
fn cm_effort(level: Option<u32>) -> u8 {
    match level {
        Some(l) if l <= 4 => 1,
        Some(l) if l <= 7 => 2,
        _ => 3,
    }
}

/// Measurement hook (`CAT_MID_EFFORT=<1|2|3>`): pin `mid`'s CM candidate effort - how
/// many model passes a block runs - the same way `CAT_CM_BITS` pins the table size and
/// `CAT_PQ_ALL` forces the PAQ lane. Read only for `Profile::Mid`, so
/// `fastest`/`fast`/`balanced`/`max`/`ultra` are inert whether or not the variable is
/// set, and no archive changes for those profiles.
///
/// SHIPPING FORM (an earlier sweep track B, KEEP decision): `mid` now defaults to
/// effort 1 — the alternative CM pass is dropped on every block. Timed A/B windows
/// (3 reps, hardened protocol, clean lock holds) measured +31.1% pooled wall-speed
/// at +3.56% pooled ratio cost across all 9 benchmark corpora (rule 1 PASS by ~9x),
/// with child CPU dropping 42-66% on every cell (the pass removal reduces work —
/// the opposite of the b25 table-cap anomaly), all rule-5 guards passing as
/// speedups (smallfiles +59.5%, tree +56.4%, silesia +48.3%), and the pooled
/// beats calculation clearing zstd-22 (2.35 MB/s @ ratio 6.33 vs 2.11 @ 5.42).
///
/// `CAT_MID_EFFORT=2` or `=3` restores the shipped two-pass behavior as an A/B
/// override for comparison; `=1` is now the default. Skipping a candidate cannot
/// change any payload's bytes: every payload that reaches the comparison is still
/// produced by an unmodified encoder and compared by length, so a hooked archive
/// decodes with the shipped decoder.
fn mid_effort_hook(profile: Profile) -> Option<u8> {
    if !matches!(profile, Profile::Mid | Profile::MidFast) {
        return None;
    }
    std::env::var("CAT_MID_EFFORT")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .map(|v| v.clamp(1, 3))
        .or(Some(1))
}

/// Measurement hook (`CAT_MID_ALT=gated`): run `mid`'s alternative CM pass only when one
/// of the two slice trials fires (`second_kind` or `column_worth`). When both trials are
/// false the shipped code falls through to `third_sel` — the state-pair lane — and runs a
/// full CM pass that the trials just said is not worth it. Gated skips that pass.
///
/// Read only for `Profile::Mid`; unset is the shipped behavior (alt runs whenever
/// `effort >= 2`). Like every candidate skip it changes which payload wins a block, never
/// a payload's bytes — both lanes are unmodified encoders compared by length — so a hooked
/// archive decodes with the shipped decoder. An earlier sweep track B prices what the
/// always-on `third_sel` fallback buys on blocks where neither trial fires.
fn mid_alt_gated(profile: Profile) -> bool {
    profile == Profile::Mid
        && std::env::var("CAT_MID_ALT")
            .map(|v| v == "gated")
            .unwrap_or(false)
}

/// Run candidate closures in batches of `allow` (`0` = all at once) and return their
/// outputs **in the order given**.
///
/// The candidates are pure functions of the block and the caller compares them by length
/// in a fixed order, so batching cannot change a byte of the archive - it only bounds how
/// many counter tables are live while the block is being coded.
fn run_wave(
    jobs: &[&(dyn Fn() -> Vec<u8> + Sync)],
    allow: usize,
    bytes_per_job: u64,
) -> Vec<Vec<u8>> {
    // A candidate is one full pass over the filtered block. Announce the whole wave
    // before its first byte, so the in-block progress never has to lower its denominator
    // when the next wave or a post-wave primed pass starts.
    crate::archive::progress::work_plan(jobs.len() as u64 * bytes_per_job);
    let meter = crate::archive::progress::current_meter();
    let step = if allow == 0 {
        jobs.len().max(1)
    } else {
        allow.max(1)
    };
    let mut out = Vec::with_capacity(jobs.len());
    let mut i = 0;
    while i < jobs.len() {
        let end = (i + step).min(jobs.len());
        let part: Vec<Vec<u8>> = std::thread::scope(|s| {
            let handles: Vec<_> = jobs[i..end]
                .iter()
                .map(|f| {
                    // A scope worker is a fresh thread: hand it the block meter that the
                    // writer installed on the scheduling thread, or its ticks are lost.
                    let meter = meter.clone();
                    s.spawn(move || {
                        let _guard = crate::archive::progress::enter_meter_opt(meter);
                        f()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        out.extend(part);
        i = end;
    }
    out
}

/// Which CM lanes run with the second mixer layer, as `(state_pair, line)`.
///
/// The layer is a learned combination where the shipped lane averages with fixed weights.
/// It is not a free win: on the *state-pair* lane it is worse on prose (a note beside the
/// method records +0.19 % tree and +0.16 % enwik8), and `mid`'s second candidate is
/// exactly that lane on the blocks that are not line-structured. So the two lanes are
/// separate switches. That split is what the central A/B asked for: with `mid` taking the
/// state-pair half it measured `mid` -0.17 % ratio on enwik8 and -0.35 % on silesia, while
/// the *line* half carries `mid`'s win there (json -443 B, -0.119 %, quick tier) and costs
/// no pass, because it swaps the mixer inside the pass `mid` already runs.
fn layered_lanes(profile: Profile) -> (bool, bool) {
    match profile {
        Profile::Max | Profile::Ultra => (true, true),
        Profile::Mid | Profile::MidFast => (false, true),
        _ => (false, false),
    }
}

fn cm_dense_payload(
    profile: Profile,
    data: &[u8],
    filtered: &[u8],
    cmp: &cm::CmParams,
    // The filter the block was coded behind. It is not a tie-breaker: the early return
    // below is refused on a container (see it), and a container is the one thing a
    // payload share cannot describe.
    filter: u8,
    dict: Option<(u32, &[u8])>,
    level: Option<u32>,
    cm_tables: usize,
) -> (Vec<u8>, bool, bool) {
    // A block that is not *clearly* text takes the wide model set - and at `ultra` it also
    // still gets the ratio ladder, because the gate that decides this is a 16 KiB stride
    // sample of the whole concatenation and one binary member can carry it.
    //
    // `canterbury` is the case that proves it: 2.81 MB of eleven files where `kennedy.xls`
    // and `ptt5` are 1.54 MB of the bytes, so the printable fraction is **50 %** and
    // `cm_candidate` says no - the whole block was coded by `encode_wide_best` at
    // 397,494 B while the pair ladder's line lane writes **373,070 B** on the very same
    // bytes, **-6.14 %**, and -2.03 % against the best *shipped* lane (method 70,
    // 380,796 B). The wide lane is kept and compared by size, so a block it really wins
    // (every executable measured) keeps it; only the blocks where the ladder is smaller
    // move. `mid`/`max` keep the early return: the ladder is `ultra`'s trade.
    let texty = cm_candidate(data);
    if !texty && profile != Profile::Ultra {
        let mut wide = cm::CmParams::wide();
        wide.mem_bits = cmp.mem_bits;
        return (
            cm::encode_wide_best(
                filtered,
                &wide,
                profile == Profile::Ultra,
                profile == Profile::Ultra,
            ),
            false,
            false,
        );
    }
    let wide_only = if texty {
        None
    } else {
        let mut wide = cm::CmParams::wide();
        wide.mem_bits = cmp.mem_bits;
        // The stride trial is `max`'s too (it is what `max` bought in an earlier sweep); the
        // APM/SSE comparison is not - `sse_trial` follows the profile, so `max` and `mid`
        // never write method 102 and their archives stay byte-identical.
        let w = cm::encode_wide_best(filtered, &wide, true, profile == Profile::Ultra);
        // What the gate's population actually looks like is not the printable fraction -
        // `canterbury` (50 %), `media` (37 %), `random` (38 %) and `binaries` (36 %) all
        // sit on the same side of 60 %, so that number cannot tell a mixed text block from
        // already-compressed data. What separates them is whether the wide lane itself
        // found anything: its payload is 14 % of the block on `canterbury` and 29 % on
        // `binaries`, against 95 % on `media` and 100 % on `random`. A block the wide model
        // could not shrink to three quarters is not going to be won by six more passes, so
        // the ladder is offered only where that number is informative.
        //
        // ... except on a **container**. The premise is about raw bytes: a share of the
        // block is a share of the data. Filter 11 restates the block as a container - a
        // length table, a literal blob and one payload per re-inflated stream - and the
        // container is *larger* than the block it came from (1.16x on `media`), so the
        // share measures the container's own overhead and not the data's compressibility.
        // On `media`'s 12,402,057 B container the wide lane reaches 80 %, and the pair
        // ladder still beats it by 21,569 B: measured on the real archive block, one block,
        // 2^27/2^28, an earlier benchmark -
        //
        //   method 102 (what shipped)  9,921,659
        //   method 78, 2^27            9,914,806
        //   method 100, 2^28           9,900,090
        //
        // so the early return is refused there.
        //
        // Which lane to offer instead is not a guess. The whole ladder was run on that
        // container once, all 28 candidates (an earlier benchmark), and its
        // winner was **method 81** - the second mixer layer over the line-pair lane with the
        // continuing match model, a *narrow* pair lane, not the wide one - at 9,891,481 B
        // stored, archive **9,891,697 B** against 9,921,885 B for the tree without this
        // change: **-30,188 B** on `media`, -0.30 % of its archive and -0.12 % of the
        // thirteen-corpus total. So one lane is offered by name rather than 28 by the
        // ladder: 81 is already in the `ultra` candidate set (the wave and
        // `cm_candidate_count` do not move, and no id, filter or bit is new), the ladder
        // itself offers it exactly when `big_match` holds, so the direct call mirrors that
        // gate, and it costs one pass instead of 28 - the two forms write the same payload
        // byte for byte (an earlier benchmark), and §153.5 of the measurement log
        // prices the pass. The wide lane is still a candidate compared by size, so a
        // container the lane does not win keeps the payload it had.
        if w.len() * 4 >= filtered.len() * 3 {
            if filter == FILTER_REPLAY && data.len() >= (8 << 20) {
                crate::archive::progress::work_plan(filtered.len() as u64);
                let mm_bm = cm::encode_second_layer_mm_block(filtered, cmp);
                if mm_bm.len() < w.len() {
                    return (mm_bm, false, false);
                }
            }
            return (w, false, false);
        }
        Some(w)
    };
    let dense_text = matches!(profile, Profile::Max | Profile::Ultra) && digit_pct(data) <= 5;
    // The ratio profiles ask for the 2^24 match tables once a block is big enough for the
    // repeats to be far apart: 4 MiB each table at 2^20 is 1M slots for 8M+ positions, and
    // the miss is not subtle on data that repeats itself (the measurement log §2.44: -31 % on a
    // versioned slice, -0.04 to -0.15 % on six ordinary corpora, +128 MiB per block).
    let big_match = matches!(profile, Profile::Max | Profile::Ultra) && data.len() >= (8 << 20);
    let primary = |d: &[u8], dense: bool| {
        if dense && big_match {
            cm::encode_tuned_v20_pair_bm_block(d, cmp)
        } else if dense {
            cm::encode_tuned_v20_pair_block(d, cmp)
        } else {
            cm::encode_tuned_v11_apm_block(d, cmp)
        }
    };
    // The V24 state-pair lane with the sharpened mixer selector (`cm::SELECTOR_EXP`): one
    // switch on top of the candidate that wins the blocks where the selector helps.
    // Offered as a *candidate*, compared by size, so a block the selector does not help
    // keeps what it had.
    // Which lanes take the second mixer layer (method 65/68). `mid` takes the line half
    // only: that half is a free swap inside a pass it already runs, and the state-pair half
    // is measurably worse on the prose blocks that make up `mid`'s second candidate.
    // `layered_lanes` carries the numbers (the earlier notes §3 D).
    let (layered, layered_line) = layered_lanes(profile);
    let third_sel = |d: &[u8]| {
        if layered {
            cm::encode_second_layer_block(d, cmp, big_match)
        } else if big_match {
            cm::encode_tuned_v25_state_pair_bm_block(d, cmp)
        } else {
            cm::encode_tuned_v25_state_pair_block(d, cmp)
        }
    };
    // The layer rides on the line lane too (method 68), which is the lane that wins the
    // line-structured corpora: on the 2 MiB slices it is -1.33 % binaries, -0.21 % json
    // and -0.18 % csv. `mid` keeps *this* half of the layer: the line lane is the pass
    // `mid` was already paying for there, so it costs no pass and no table, and it is the
    // half that carries the measured json win. The state-pair half stays with the ratio
    // profiles, where the layer is a net win; on prose it is not (the earlier notes
    // §3 D), and `mid`'s second candidate is the state-pair lane exactly on the blocks that
    // are *not* line-structured, so substituting there is what cost enwik8 and silesia.
    let line_sel = |d: &[u8]| {
        if layered_line {
            cm::encode_line_layer_block(d, cmp, big_match)
        } else {
            cm::encode_tuned_v25_line_block(d, cmp)
        }
    };

    if profile != Profile::Ultra {
        // The second candidate is a full pass of its own, and which one it is depends only
        // on the bytes, so both decisions are made before either pass runs and the two
        // passes share the block's wall clock instead of queueing behind each other. Same
        // payloads, same comparisons, byte-identical archive (the measurement log §2.74).
        //
        // The two slice trials that make those decisions are independent pure functions of
        // the same bytes and used to run one after the other on this thread - 0.05-0.2 s of
        // serial latency before either candidate pass could start. One scope, same two
        // booleans, same payloads, byte-identical archive (the earlier notes).
        //
        // They are also skipped outright when `cm_effort` will not spawn the candidate they
        // select: `alt` below is gated on `effort >= 2`, and `second_kind` / `column_worth`
        // are read nowhere else (both readers sit inside `if let Some(second)`, which is
        // `None` at effort 1). So at `-l <= 4` this was 0.05-0.2 s per block spent choosing
        // a payload that was then discarded.
        let effort = mid_effort_hook(profile).unwrap_or_else(|| cm_effort(level));
        let (second_kind, column_worth) = if effort >= 2 {
            std::thread::scope(|s| {
                let line = s.spawn(|| line_trial_worth_it(filtered));
                let column = s.spawn(|| column_trial_worth_it(filtered));
                (line.join().unwrap_or(false), column.join().unwrap_or(false))
            })
        } else {
            (false, false)
        };
        // `max` offers the *second-layer* lane (method 65) beside the lane it would otherwise
        // run: same counters, same contexts, a learned combination where the shipped lane
        // averages with fixed weights. Measured on 2 MiB slices at 2^26 it is -0.56 % csv,
        // -1.20 % binaries, -1.57 % versioned, -0.32 % json and +0.19 % / +0.16 % on tree and
        // enwik8, so it is offered as a candidate and compared by size: the blocks it does not
        // help keep the payload they had, and the archive cannot grow.
        let alt = |d: &[u8]| {
            if column_worth {
                cm::encode_column_block(d, cmp)
            } else if second_kind {
                line_sel(d)
            } else {
                third_sel(d)
            }
        };
        // Sample-based selection (both candidates encode a 512 KiB slice, then only the
        // winner encodes the block) was built and measured here, and it does not work:
        // 42.39 s against 41.23 s on json+csv+canterbury at 24 threads, for an identical
        // pooled ratio of 10.635.
        //
        // The reason is that the sample serialised work which had been parallel: two
        // candidates already run on two threads, and these corpora yield few enough
        // blocks (13 for json) that the pool had free cores for them, so a pass on a
        // separate thread was close to free. Encoding the sample on the block's own
        // thread paid 0.25 of a pass in series to save a pass that cost nothing.
        //
        // A CM pass is *not* dominated by setup - measured 0.3 MB/s on a 512 KiB slice
        // and the same 0.3 MB/s on a 4 MiB one, i.e. linear in bytes - so a cheaper
        // sample would not rescue the idea either. What does pay is not running the
        // second candidate at all, which is `cm_effort` (the level knob): 41.2 -> 26.4 s.
        // Same batched runner as the five-candidate wave above: two passes on two threads
        // when the budget allows it, two in series when it does not, and the same bytes
        // either way.
        // CAT_MID_ALT=gated: skip the alt pass when both slice trials are false (the
        // shipped fallback would run third_sel — a full CM pass the trials just rejected).
        let run_alt = effort >= 2 && !(mid_alt_gated(profile) && !second_kind && !column_worth);
        let here_job = || primary(filtered, dense_text);
        let alt_job = || alt(filtered);
        let mut jobs: Vec<&(dyn Fn() -> Vec<u8> + Sync)> = Vec::with_capacity(2);
        jobs.push(&here_job);
        if run_alt {
            jobs.push(&alt_job);
        }
        // The dictionary-primed pass `max` may run after this wave is part of the same
        // announced budget from the first tick, so the meter never has to re-scale.
        if profile == Profile::Max
            && data.len() >= PRIME_MIN_BLOCK
            && cm_effort(level) >= 3
            && dict.filter(|(_, h)| !h.is_empty()).is_some()
        {
            crate::archive::progress::work_plan(filtered.len() as u64);
        }
        let mut results = run_wave(&jobs, cm_tables, filtered.len() as u64).into_iter();
        let cold = results.next().expect("primary lane");
        let second = run_alt.then(|| results.next().expect("alternative lane"));
        // `ultra` primes unconditionally: it exists to spend whatever a ratio point costs.
        // `max` primes only once a block is big enough that an archive cannot be a long
        // chain of them. Measured at `max`'s 8 MiB default on 100 MB of enwik8, priming is
        // -3.18 % of ratio (22,199,794 -> 21,494,479 B) but x2.5 pack and **x9.3** verify
        // (62.1 -> 575.0 s), and a small member in the last block can no longer be read
        // without decoding the twelve blocks in front of it. The same mechanism at a
        // geometry that yields few blocks is a different trade, so the gate is the block
        // size rather than the profile.
        // The anchor candidate was built for `max` too and measured and *declined*: an
        // anchored payload is one more full CM pass, so at `max` it costs 2.06x pack for
        // -0.29 % (4 MiB tail) or 2.37x for -1.10 % (16 MiB tail) on enwik8. `max`'s
        // charter is speed, `ultra` already offers the trade unconditionally, and the
        // payload that pays for it there is the same one. the measurement log §2.111.
        let anchor_used = false;
        let (mut best, mut primed_used) =
            if profile != Profile::Max || data.len() < PRIME_MIN_BLOCK || cm_effort(level) < 3 {
                (cold, false)
            } else {
                match dict.filter(|(_, h)| !h.is_empty()) {
                    Some((id, hist)) => {
                        let tail = &hist[hist.len().saturating_sub(PRIME_TAIL_MAX)..];
                        let primed = cm::encode_dict_pair_block(filtered, cmp, tail, id);
                        if primed.len() < cold.len() {
                            (primed, true)
                        } else {
                            (cold, false)
                        }
                    }
                    None => (cold, false),
                }
            };
        // The line model pays at `max` too, on the same corpora and by the same margin as at
        // `ultra` (the measurement log §2.57), so the same candidate runs there - behind the same
        // slice trial, and compared by size, so a block that does not want it keeps what it
        // had. `max`'s charter is speed, which is why it is the trial rather than the pass
        // that decides.
        // The line model and its sharper-selector variant are the same pass with one switch
        // between them, so `max` runs one of them and not both: the selector variant, which
        // measured ahead of plain V23 on every line-structured corpus tried (the measurement log
        // §2.61). Where the line model is not worth a pass at all, the selector is offered on
        // the state-pair lane instead, which is the lane those blocks already prefer.
        if let Some(second) = second {
            if second.len() < best.len() {
                best = second;
                if second_kind {
                    primed_used = false;
                }
            }
        }
        return (best, primed_used, anchor_used);
    }
    // `ultra` asks both counter schemes, and they are independent pure functions of the same
    // bytes, so the second one runs on its own thread instead of behind the first. Same two
    // candidates, same comparison, byte-identical archive; the cost is one more 2^27 table
    // live per block (256 MiB), not one more pass of wall time.
    //
    // The third candidate is the promoted probe configuration: V11's contexts on state
    // counters with pair mode and the extra block table (`METHOD_CM_TUNED_V24_STATE_PAIR`).
    // Measured against the pair model it competes with: 944,412 B against 945,311 B on a
    // 4 MiB enwik8 slice and 7,121,629 B against 7,128,471 B on a full 32 MiB block
    // (-0.096 %), with json, source trees, Silesia and executables unchanged because the
    // pair model or the packet lane wins there. A candidate compared by size, so a block
    // where it loses keeps the payload it already had; the cost is one more table live per
    // block and nothing on the wall clock, because it runs beside the others.
    let dict_ok = dict.filter(|(_, h)| !h.is_empty());
    let effort = cm_effort(level);
    // Read only by the two `effort >= 3` candidates below, so at a lower level the trial
    // cannot change a payload and is not paid for. Same boolean wherever it is read;
    // `ultra` at its default (no level, effort 3) is unchanged.
    let line_worth = effort >= 3 && line_trial_worth_it(filtered);
    // The column lane (method 71) is in `max`'s arm and was missing from `ultra`'s, so the
    // densest profile offered every candidate `max` had except the one that wins a table:
    // on the csv corpus `max` ships 9.865 against `ultra`'s 9.790 (-0.76 %), and this lane
    // is the only payload `max` can name that `ultra` never coded. Same gate as there - a
    // 64 KiB slice has to say the transpose wins by 0.3 % before the pass runs - and the
    // same comparison by size, so a block it does not help keeps what it had.
    let column_worth = effort >= 2 && column_trial_worth_it(filtered);
    // The column-context lane (82) is method 78 plus four switches, and most of what they
    // buy is line-structured: on the container it moves `canterbury` -1.22 %, `tree`
    // -1.73 %, `smallfiles` -1.77 %, `binaries` -0.52 %, `enwik8` -0.39 %, `silesia`
    // -0.20 %, and leaves `csv`/`json`/`logs`/`versioned` **byte-identical** because
    // another lane already wins those blocks. A full pass to learn that is 48 % of `json`'s
    // pack time, so the trial decides first, exactly as it does for the column lane. It can
    // only skip a pass - method 78 stays a candidate, so a block 82 would not have beaten
    // is byte-identical.
    let lcol_worth = effort >= 3 && line_col_trial_worth_it(filtered);
    let here_job = || primary(filtered, dense_text);
    let other_job = || primary(filtered, !dense_text);
    let third_job = || {
        if big_match {
            cm::encode_tuned_v24_pair_bm_block(filtered, cmp)
        } else {
            cm::encode_tuned_v24_state_pair_block(filtered, cmp)
        }
    };
    let sel_job = || third_sel(filtered);
    let ind_job = || cm::encode_line_ind_block(filtered, cmp);
    let col_job = || cm::encode_column_block(filtered, cmp);
    // The line contexts on pair counters (method 78): the one lane the ladder was
    // missing, and the largest single move it had left at 2^27.
    let lp_job = || cm::encode_line_pair_block(filtered, cmp);
    // The two lanes that win blocks, with the *continuing* match model: method 80 is
    // 78's twin and method 81 is 74's, each at the table size its twin already uses.
    // Offered beside them and compared by size - the change is a win on the repeat-heavy
    // corpora and a small loss on `json` - and a candidate that loses is discarded, so no
    // block can grow. 80 keeps 74's gate (2^24 tables only once a block is big enough
    // for a 2^24 pair of them to be free).
    let mm_job = || cm::encode_line_pair_mm_block(filtered, cmp);
    let mm_bm_job = || cm::encode_second_layer_mm_block(filtered, cmp);
    // Methods 85/86: 80's lane with the 4-way bucket, at the table size the block can
    // afford. 85 keeps the 2^24 pair the pool plan already charges to blocks of 8 MiB and
    // up (as 74/81 do); 86 keeps 80's 2^20 pair below that, so the plan's charge is exact
    // either way and exactly one extra pair lane is offered per block. A block neither
    // beats keeps the payload it had.
    let mm_bucket_job = || cm::encode_line_pair_mm_bucket_block(filtered, cmp);
    let mm_bucket_small_job = || cm::encode_line_pair_mm_bucket_small_block(filtered, cmp);
    // The timestamp delta lane (method 79): the line-pair lane over a block whose per-line
    // ISO-8601 timestamps were replaced by their fixed-width deltas. It is offered on the
    // *bytes*, not on a slice: `logts::worth_it` is one allocation-free pass that answers
    // yes only when every line of the whole block is stamped and monotone, so a block that
    // merely starts with a date declines on its second line and pays nothing. The
    // candidate is compared by size and last in the order, so a block where it ties keeps
    // the payload it shipped with, and no corpus but a log reaches it.
    let ts_worth = effort >= 3 && crate::logts::worth_it(filtered);
    let ts_job = || cm::encode_line_ts_block(filtered, cmp);
    // The delta *lane* (method 90) beside the delta *field* (79): the same model over a
    // transform that sizes the field to the block's widest delta and moves it out of the
    // line head into one plane per decimal digit. Both are gated on the same
    // `logts::worth_it`, so the pass is paid on the same blocks and no other corpus can
    // reach either; 90 is compared by size *after* 79, so a block where 79 wins keeps 79's
    // payload and nothing can grow. Measured on `logs` at the container: see the measurement log
    // an earlier sweep.
    let ts_lane_job = || cm::encode_line_ts_lane_block(filtered, cmp);
    // Method 93: 90's lane with its *body* lane replaced by a template model - the
    // templates of the block, one id per line and one column per (template, field slot).
    // The clock is not the whole of a log: on the quick-tier corpus the delta series owns
    // 9.887 bits a line and the rest of the line still costs 36.3. Offered on the same
    // gate as 79 and 90 (so no corpus but a stamped log pays for it) and compared by size
    // after both, so a block where either still wins keeps that payload byte for byte.
    let ts_tpl_job = || cm::encode_line_ts_tpl_block(filtered, cmp);
    // The record-date delta lane (method 87): method 82's lane over a block whose
    // *column* of dates - a CSV's `timestamp`, at one byte offset on every line - was
    // replaced by the second-deltas between consecutive rows. It is the same series as
    // method 79's and the same reason it compresses badly, at the one place 79 cannot
    // reach: `logts` parses `line[0..24]` and a table's date is eleven columns in.
    // `recdate::worth_it` is the same kind of instrument - one allocation-free pass that
    // answers yes only when the lines carry a canonical 20-byte date at one offset, the
    // series is monotone and the block is that table - so a block that is not one declines
    // there and costs that pass and nothing more; the same pass `logts::worth_it` charges
    // on every block anyway. A date at the head of the line declines by construction,
    // because that is 79's shape and offering it twice would give every log block two
    // candidates where one already wins.
    // Compared by size and last in the order, so a block where it does not win keeps the
    // payload it shipped with.
    let rd_worth = effort >= 3 && crate::recdate::worth_it(filtered);
    let rd_job = || cm::encode_line_col_ts_block(filtered, cmp);
    // The columnar dated-table lane (method 95): the *transposition* and the date delta in
    // one body, which no shipped id offers - 71 transposes a table whose dates are still
    // twenty decimal digits, and 87 writes the delta in place so every row stays where it
    // was. `rectab::worth_it` is one pass that answers yes only when the block is a comma
    // table with a monotone date column at one field, so a log, a JSON-lines block and every
    // non-table declines there and pays that pass and nothing more. Compared by size, so a
    // block where 87 still wins keeps 87's payload byte for byte.
    let ct_worth = effort >= 3 && crate::rectab::worth_it(filtered);
    let ct_job = || cm::encode_column_ts_block(filtered, cmp);
    // The JSON name-id lane (method 96): the lane `json` ships today (94) over a body whose
    // member names are one byte each. `jsonkeys::worth_it` is one allocation-free pass over
    // the first 8 KiB that answers yes only when the block starts with an object or array and
    // holds eight name occurrences and four distinct names, so every non-JSON block declines
    // there and pays that pass and nothing more (a measurement probe: it fires on `json` and
    // on none of the other sixteen corpora). Compared by size, so a block where 94 still wins
    // keeps 94's payload byte for byte.
    let jk_worth = effort >= 3 && crate::jsonkeys::worth_it(filtered);
    let jk_job = || cm::encode_json_keys_block(filtered, cmp);
    // Method 78 plus the four switches no shipped byte could set: the column contexts
    // (`exp2` bit 7), a second first-layer mixer (bit 12), learned match confidence
    // (bit 13) and the indirect word model (bit 14). An earlier sweep dead-lane audit found them
    // implemented and enabled by nothing, and together they are -1.81 % `tree`, -1.29 %
    // `canterbury`, -0.84 % `enwik8` on 1 MiB slices against 78 - every one of the eight
    // corpora smaller, so it is a candidate and not a replacement.
    let lc_job = || cm::encode_line_col_block(filtered, cmp);
    // Method 83: method 82's lane with method 80's continuing match model. The ladder grew
    // 80 (78 + the continuing match) and 82 (78 + the four switches) as separate candidates,
    // so a block had to choose between the match model and the switches and no payload had
    // both. They stack, and 83 is smaller than *both* of its parents on all seven 1 MiB
    // middle slices measured at 2^27 (-1.78 % pooled against 78); it is offered beside them
    // and compared by size, so a block where it does not win - `json` and `csv` prefer 82 by
    // 64 bytes on a slice - keeps the payload it had.
    let lc_mm_job = || cm::encode_line_col_mm_block(filtered, cmp);
    // Method 84: 83's lane plus the two switch bits no id had set - two more sparse
    // contexts (`exp2` bit 5) and the two-byte indirect history (bit 8). An earlier sweep priced
    // this pair of bits on 83's lane at -0.451 % pooled over seven 1 MiB middle slices at
    // 2^27 and -1.357 % on `binaries`, the largest single number that sweep produced, and
    // it was left unshipped for want of a container series. Behind the same gate as 82
    // and 83: the trial prices the *column* switch group, which all three carry, and this
    // bit pair moves the same corpora in the same direction (six of seven slices smaller,
    // `tree` +18 B). Offered after its parents and compared by size, so a block where it
    // does not win keeps the payload an earlier candidate wrote.
    let lc_mm_wide_job = || cm::encode_line_col_mm_wide_block(filtered, cmp);
    // Method 88: 84's lane with a per-context mixer learning rate. It is the same lane
    // and the same switch words; only the shift the mixer's weight update uses changes,
    // and it changes per context instead of once per block. Offered immediately after 84
    // and compared by size, so a block where 84's one global rate still wins keeps 84's
    // payload - which is what makes it a candidate and not a replacement.
    let lc_mm_wide_lr_job = || cm::encode_line_col_mm_wide_lr_block(filtered, cmp);
    // Method 89: method 83's lane plus the bucket, the second mixer layer, the sparse pair
    // and the 16-bit indirect history. The round-15 combination search priced every one of
    // those bits alone and every pair it could reach, and the four together are -0.20 % on
    // 1 MiB middle slices at 2^27 against 83 - `binaries` -1.48 %, `smallfiles` -0.84 %,
    // `logs` -0.82 %, `json` -0.41 %, at the cost of 0.22-0.44 % on `canterbury`, `tree`
    // and `silesia`. That is a candidate and not a replacement, and the ladder's
    // compare-by-size makes it a free one: a block 83 wins keeps 83's payload byte for
    // byte. It shares 82's trial gate, which is where the line-shaped switches it turns on
    // are worth a pass.
    let lc_layer_job = || cm::encode_line_col_layer_block(filtered, cmp);
    // Method 91: 84's lane plus the fourth switch word's surviving long contexts - an
    // order-8 context in a 2^22-slot table of its own, the same context through the shared
    // table, the (2,4,8) skip-gram and the word-prefix context. Ungated, like 78/80/85/86:
    // the 64 KiB / 2^20 sample the other lanes are gated on reads `binaries` +0.158 % and
    // `logs` +0.070 %, where the 1 MiB / 2^27 slice reads `binaries` -0.414 %, so for
    // *this* feature the sample is not a predictor and a gate would skip its second-largest
    // win. Speed is the only thing that pays for it, and that is not what `ultra` sells.
    let lc_mm_long_job = || cm::encode_line_col_mm_wide_long_block(filtered, cmp);
    // Method 92: 91's lane plus the agreement stage - one SSE keyed on whether the first
    // layer's own decision agrees with the bit the match model expects. The stage costs
    // 24 KiB and a table read per coded bit; what it buys on the fifteen 1 MiB slices is
    // small and concentrated (`binaries` -0.15 %, nine of fifteen smaller, two larger),
    // which is a candidate's shape and not a replacement's. Ungated, exactly like 91: the
    // 64 KiB sample that gates the other lanes mis-reads this family on `binaries`, and
    // the ladder's compare-by-size keeps every block where it does not win.
    let lc_mm_long_agree_job = || cm::encode_line_col_mm_wide_long_agree_block(filtered, cmp);

    // Method 94: 91's lane with a finer state in the table its dedicated context reads.
    // Offered immediately after 91 and 92 and compared by size like every other candidate,
    // so the extra 8 MiB it holds is only paid by a block where it wins - and a block it
    // does not win keeps the earlier payload byte for byte. Ungated for the same reason 91
    // is: the 64 KiB sample is not a predictor for this family.
    let lc_mm_long_fine_job = || cm::encode_line_col_mm_wide_long_fine_block(filtered, cmp);
    // Method 97: 94's lane plus a *causal x86-64 length sweep* as one more mixer input -
    // the role of the byte (prefix / opcode / ModRM / SIB / displacement / immediate),
    // crossed with the instruction's opcode, the field's column and the previous byte. It
    // is derived from the bytes the decoder already has, so nothing travels in the payload
    // and a block that is not code gives the sweep stable, uninformative roles that the
    // mixer learns to ignore. Offered immediately after 94 and compared by size like every
    // other candidate, so a block where it does not win keeps the payload 94 wrote. Ungated
    // for the same reason 91/94 are: the 64 KiB sample is not a predictor for this family -
    // and on `binaries` the sweep needs a megabyte to fill its roles, so a cheap gate would
    // measure the cold start rather than the feature.
    let lc_mm_long_x86_job = || cm::encode_line_col_mm_wide_long_x86_block(filtered, cmp);
    // Method 99: 97's lane under the counter table 98 widened - the one cell that neither
    // id could name, since 97's ceiling is 2^27 and 98's word has no x86 bit. Priced in the
    // probe first, on the same seven slices 97 was priced on: the table is worth -0.4835 %
    // pooled on top of 97's lane, ten times the bar this candidate was supposed to clear.
    // Offered immediately after 97 and compared by size like every other candidate, so a
    // block where the wider table does not pay keeps the payload 97 wrote.
    let lc_mm_long_x86_wide_job =
        || cm::encode_line_col_mm_wide_long_x86_table28_block(filtered, cmp);
    // Method 98: the same lane under a counter table one bit wider (2^28 slots), which no
    // other id but 99 may declare. It is a *candidate* and nothing else - the pass runs,
    // the payload is compared by length like every other one, and a block where the wider
    // table does not pay keeps the payload an earlier lane wrote, so this can only ever
    // shrink an archive. What it costs is a full CM pass per admitted block and 1.09 GiB
    // of declared decoder memory instead of 0.55 GiB, both of which `plan_pool` prices.
    let lc_mm_long_wide_job = || cm::encode_line_col_mm_wide_long_table28_block(filtered, cmp);
    // Method 100: 98's lane with the per-context learning-rate schedule 88 ships. The cell
    // neither parent can name - 88 cannot declare 2^28, 98 has no schedule - and the only
    // id in the set that spends **no** new switch bit: the schedule is a decoder-derived
    // constant (`cm::LR_CTX_SCHED`) behind the same `exp` bit 14, and the table size still
    // travels in the payload. Offered immediately after 98 and compared by size like every
    // other candidate, so a block the schedule does not help keeps the payload 98 wrote.
    // Priced on `silesia`'s own 8 MiB block, which is the block that wants it
    // (`the measurement log` §148): -6,050 B on 92's lane at 2^27, and the seven-slice pool
    // says -0.383 % with all seven slices smaller.
    let lc_mm_long_wide_lr_job =
        || cm::encode_line_col_mm_wide_long_lr_table28_block(filtered, cmp);
    // Method 101: 97's lane with the **second-order instruction context** `exp4` had one bit
    // left for - the operand size `REX.W` and the `0x66` prefix imply, crossed with the
    // field. Everything else is 97's: the same model, the same three words, the same
    // 2^27 ceiling, the same 8 MiB `t_long`. It allocates no table, so what it costs is one
    // more pair lane in the wave and one more full CM pass per admitted block, which is the
    // number this round's -0.1 % bar was set against. Priced at -2.038 % pooled over seven
    // `BCJ3`-filtered 1 MiB slices and -1.909 % on two `bash.exe` slices it was not priced
    // on, and offered immediately after 97 so a block where the second-order slot does not
    // pay keeps 97's payload byte for byte.
    let lc_mm_long_x86_opsize_job =
        || cm::encode_line_col_mm_wide_long_x86_opsize_block(filtered, cmp);
    let mut jobs: Vec<&(dyn Fn() -> Vec<u8> + Sync)> = Vec::with_capacity(24);
    jobs.push(&here_job);
    if effort >= 2 {
        jobs.push(&other_job);
        jobs.push(&third_job);
    }
    if effort >= 3 {
        jobs.push(&sel_job);
        jobs.push(&ind_job);
        jobs.push(&lp_job);
        jobs.push(&mm_job);
        if big_match {
            jobs.push(&mm_bm_job);
            jobs.push(&mm_bucket_job);
        } else {
            jobs.push(&mm_bucket_small_job);
        }
        if lcol_worth {
            jobs.push(&lc_job);
            jobs.push(&lc_mm_job);
            jobs.push(&lc_mm_wide_job);
            jobs.push(&lc_mm_wide_lr_job);
            jobs.push(&lc_layer_job);
            jobs.push(&lc_mm_long_job);
            jobs.push(&lc_mm_long_agree_job);
            jobs.push(&lc_mm_long_fine_job);
            jobs.push(&lc_mm_long_x86_job);
            jobs.push(&lc_mm_long_x86_opsize_job);
            jobs.push(&lc_mm_long_x86_wide_job);
            jobs.push(&lc_mm_long_wide_job);
            jobs.push(&lc_mm_long_wide_lr_job);
        }
    }
    if column_worth {
        jobs.push(&col_job);
    }
    if ts_worth {
        jobs.push(&ts_job);
        jobs.push(&ts_lane_job);
        jobs.push(&ts_tpl_job);
    }
    if rd_worth {
        jobs.push(&rd_job);
    }
    if ct_worth {
        jobs.push(&ct_job);
    }
    if jk_worth {
        jobs.push(&jk_job);
    }
    // The post-wave dictionary-primed pass and the two line passes are announced here,
    // before the wave starts, so every candidate shares one stable denominator.
    let extra_passes = u64::from(dict_ok.is_some()) + if line_worth && effort >= 3 { 2 } else { 0 };
    if extra_passes > 0 {
        crate::archive::progress::work_plan(extra_passes * filtered.len() as u64);
    }
    let mut results = run_wave(&jobs, cm_tables, filtered.len() as u64).into_iter();
    let here = results.next().expect("primary lane");
    let other = (effort >= 2).then(|| results.next().expect("alt primary"));
    let third = (effort >= 2).then(|| results.next().expect("v24 pair"));
    let sel = (effort >= 3).then(|| results.next().expect("second layer"));
    let ind = (effort >= 3).then(|| results.next().expect("line indirect"));
    let lp = (effort >= 3).then(|| results.next().expect("line pair"));
    let mm = (effort >= 3).then(|| results.next().expect("line pair, continuing match"));
    let mm_bm =
        (effort >= 3 && big_match).then(|| results.next().expect("second layer, continuing match"));
    let mm_bucket = (effort >= 3 && big_match).then(|| {
        results
            .next()
            .expect("line pair, continuing match, bucketed, 2^24")
    });
    let mm_bucket_small = (effort >= 3 && !big_match).then(|| {
        results
            .next()
            .expect("line pair, continuing match, bucketed, 2^20")
    });
    let lc = lcol_worth.then(|| results.next().expect("line col"));
    let lc_mm = lcol_worth.then(|| results.next().expect("line col, continuing match"));
    let lc_mm_wide = lcol_worth.then(|| results.next().expect("line col, continuing match, wider"));
    let lc_mm_wide_lr = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, continuing match, wider, per-context rate")
    });
    let lc_layer = lcol_worth.then(|| results.next().expect("line col, bucket, layer, sparse"));
    let lc_mm_long = lcol_worth.then(|| results.next().expect("line col, wider, long contexts"));
    let lc_mm_long_agree = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, agreement")
    });
    let lc_mm_long_fine = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, finer state")
    });
    let lc_mm_long_x86 = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, x86 roles")
    });
    let lc_mm_long_x86_opsize = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, x86 roles, operand size")
    });
    let lc_mm_long_x86_wide = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, x86 roles, 2^28 table")
    });
    let lc_mm_long_wide = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, 2^28 table")
    });
    let lc_mm_long_wide_lr = lcol_worth.then(|| {
        results
            .next()
            .expect("line col, wider, long contexts, 2^28 table, per-context rate")
    });
    let col = column_worth.then(|| results.next().expect("column lane"));
    let ts = ts_worth.then(|| results.next().expect("line timestamp"));
    let ts_lane = ts_worth.then(|| results.next().expect("line timestamp lane"));
    let ts_tpl = ts_worth.then(|| results.next().expect("line timestamp, template body"));
    let rd = rd_worth.then(|| results.next().expect("line col, record date"));
    let ct = ct_worth.then(|| results.next().expect("columnar dated table"));
    let jk = jk_worth.then(|| results.next().expect("json name ids"));
    // Every job pushed above is consumed exactly once, in the order it was pushed. Without
    // this a candidate can be *computed and thrown away* - which is what happened to the
    // record-date lane on its first afternoon: it was pushed fifteenth, the fourteen
    // `next()` calls above never asked for a fifteenth, and `csv` measured byte-identical
    // to no lane at all while the lane's own payload was 1.8 % smaller. A wave is the one
    // place in the codec where the number of producers and the number of consumers can
    // drift apart silently, so it is checked here rather than counted by hand.
    assert!(
        results.next().is_none(),
        "run_wave returned more payloads than the ladder consumes: a candidate is computed \
         and then discarded"
    );
    // The candidates above are the same five, compared in the same order: the selector on
    // the state-pair lane (0.8-1.3 % on 4 MiB slices, the measurement log §2.61) and the indirect
    // line lane (method 70: -0.81 % json, -0.83 % a source tree). `run_wave` runs them in
    // batches of `knobs.cm_tables`, so a small budget serialises the passes instead of
    // multiplying the memory they hold; a large one is the single wave it always was.
    let mut best = match other {
        Some(b) if b.len() < here.len() => b,
        _ => here,
    };
    // The wide model set enters the same comparison, as one more candidate.
    if let Some(w) = wide_only {
        if w.len() < best.len() {
            best = w;
        }
    }
    let mut primed_used = false;
    best = match third {
        Some(c) if c.len() < best.len() => c,
        _ => best,
    };
    best = match sel {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    best = match ind {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // The pair-counter line lane. Compared before the column lane, so a block neither
    // of them beats keeps the payload it already had, byte for byte.
    best = match lp {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    best = match mm {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    best = match mm_bm {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 85 (blocks of 8 MiB and up) or 86 (below): 80's lane with the 4-way bucket.
    // Last among the match-model lanes so a tie keeps the payload the earlier ones wrote.
    best = match mm_bucket.or(mm_bucket_small) {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 82: method 78's lane plus the column contexts and the second first-layer
    // mixer. Compared after 78 and before the column lane, so a block neither beats keeps
    // the payload it already had, byte for byte.
    best = match lc {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 83, the same lane with the continuing match model. Compared immediately after
    // its parent and by the same rule, so a block 82 wins keeps 82's payload.
    best = match lc_mm {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 84, the same lane with the two bits 83 leaves unset. Last of the family and
    // compared by the same rule, so the one corpus where it is 18 bytes worse than 83 on a
    // slice keeps 83's payload.
    best = match lc_mm_wide {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 88: 84's lane with the per-context mixer learning rate. Compared immediately
    // after 84, so a block where the one global rate is still the better answer keeps 84's
    // payload byte for byte - this candidate can only ever shrink a block.
    best = match lc_mm_wide_lr {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 89, 83's lane plus four switches that no earlier byte could set. Last of the
    // line-column family and by the same rule, so a tie keeps the payload 83 wrote.
    best = match lc_layer {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 91, 84's lane plus the long contexts. Compared last of the family and by the
    // same rule, so a block where it does not win keeps the payload 83/84/88/89 wrote: the
    // candidate set only ever *removes* a pass. An earlier sweep measured it against master with 89
    // already in the ladder - the two compete for `binaries` and `json`, and 91's gain on a
    // block is the difference from whatever the ladder already reached there.
    best = match lc_mm_long {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 92, 91's lane plus the agreement stage, immediately after it and by the same
    // rule - so a block where 91 still wins keeps 91's payload byte for byte, and a block
    // where neither wins keeps whatever 83/84/88/89 wrote.
    best = match lc_mm_long_agree {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 94: 91's lane with the dedicated table's slot grown to four bytes. Same rule
    // and immediately after both of its parents, so a block where the 4-bit count is
    // already enough keeps 91's payload and a block the agreement stage still wins keeps
    // 92's - the finer state is only ever *offered*, never imposed.
    best = match lc_mm_long_fine {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 97: 94's lane plus the causal x86-64 role context. Last of the long-context
    // family and by the same rule, so a block where it does not win keeps 91/92/94's bytes.
    best = match lc_mm_long_x86 {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 101: 97's lane with the second-order instruction context. Immediately after
    // 97, which is the lane it is a superset of, so a block where the second-order slot
    // does not pay keeps 97's payload byte for byte and the candidate can only ever shrink
    // a block. Compared *before* 99 and 98: the three are independent and a block can want
    // any one of them, and a tie between 101 and 97 keeps 97 - the cheaper read of the two,
    // since it declares one fewer mixer input.
    best = match lc_mm_long_x86_opsize {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 99: 97's lane with the counter table at 2^28 slots. Immediately after 97 and
    // by the same rule, so a block where the wider table does not pay keeps 97's payload
    // byte for byte - and a block where the two tie keeps 97, which is the cheaper read.
    best = match lc_mm_long_x86_wide {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 98: 92's lane with the counter table at 2^28 slots. Last of the family and by
    // the same rule, so a block where the wider table does not pay keeps the payload 91,
    // 92 or 94 wrote. With 99 and 100 it is one of the three candidates that declare more
    // than 2^27 slots, and one of the three `wave_cost` charges at the wider size.
    best = match lc_mm_long_wide {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 100: 98's lane with 88's per-context learning-rate schedule. Immediately after
    // 98 and by the same strict rule, so a block where the schedule does not pay keeps 98's
    // payload byte for byte and a tie keeps 98 - which is the cheaper read, since 98 is the
    // lane the ladder has shipped on this block since the wide table landed.
    best = match lc_mm_long_wide_lr {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 71 over the transposed block: the lane `max` uses to win a table.
    best = match col {
        Some(c) if c.len() < best.len() => c,
        _ => best,
    };
    // Method 79 over the timestamp-delta block. Last in the order on purpose: a block
    // where two payloads tie keeps the one an earlier build wrote.
    best = match ts {
        Some(t) if t.len() < best.len() => t,
        _ => best,
    };
    // Method 90 over the delta lane: the same model as 79 with the field sized to the
    // block's widest delta and moved out of the line head. Immediately after 79 and by the
    // same rule, so a block 79 still wins keeps 79's payload byte for byte.
    best = match ts_lane {
        Some(t) if t.len() < best.len() => t,
        _ => best,
    };
    // Method 93 over the template model of the same body lane. Immediately after 90 and by
    // the same rule, so a block 90 still wins keeps 90's payload byte for byte and a block
    // neither wins keeps whatever 79 or the general lanes wrote.
    best = match ts_tpl {
        Some(t) if t.len() < best.len() => t,
        _ => best,
    };
    // Method 87 over the record-date delta block: 82's lane over the same records with
    // the date column replaced by its second-deltas. After 79 and by the same rule - a
    // tie keeps the payload an earlier build wrote.
    best = match rd {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 95 over the columnar dated table: 82's lane over the transposition with the
    // date column as its deltas. Last among the table lanes and by the same rule, so a
    // block 87 wins keeps 87's payload byte for byte.
    best = match ct {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // Method 96, the JSON name-id lane: 94's lane over the same block with each member name
    // replaced by one byte. Last in the order and by the same rule, so a block where 94 still
    // wins keeps 94's payload byte for byte - and since `json` ships 94 today, the lane can
    // only ever *remove* bytes from a block that was already JSON.
    best = match jk {
        Some(d) if d.len() < best.len() => d,
        _ => best,
    };
    // The tail - priming on the predecessor's tail, V23's line contexts, and the sharpened
    // line selector - used to run one after another, so a line-structured block paid four
    // model passes of wall clock while the pool sat idle: three tables are live at that
    // point either way, and `ultra`'s 64 MiB geometry leaves it one or two blocks to work
    // with on almost every corpus. Run as one wave of at most three, the same payloads are
    // compared in the same order and the archive is byte-identical, while the block pays
    // two passes instead of four (the measurement log §2.84). Peak tables are unchanged at four, so
    // the writer's per-block charge does not move.
    let work_meter = crate::archive::progress::current_meter();
    let (primed, line, sharp) = std::thread::scope(|s| {
        // A model primed with the predecessor's tail starts where the previous block left
        // off instead of cold - the whole of `zpaq -m5`'s advantage on a solid stream, and
        // it needs no similarity between blocks, only adjacency. Measured on two adjacent
        // 2 MiB enwik8 slices with the model held fixed: 573,967 B cold against 538,029 B
        // primed at a 2 MiB tail (+6.26 %), +2.73 % at 256 KiB, +1.36 % at 64 KiB.
        let primed = dict_ok.map(|(id, hist)| {
            let tail = &hist[hist.len().saturating_sub(PRIME_TAIL_MAX)..];
            let meter = work_meter.clone();
            s.spawn(move || {
                let _guard = crate::archive::progress::enter_meter_opt(meter);
                cm::encode_dict_pair_block(filtered, cmp, tail, id)
            })
        });
        // V23 is V11's contexts plus two line-aligned ones (the byte at the same column of
        // the previous line, and the pair). An earlier sweep withdrew it for measuring byte-identical
        // to V11, because its two contexts were predicted and never trained and the mixer
        // learned to ignore a constant, so they were a constant input the mixer could only
        // learn to ignore (the measurement log §2.56). Trained, on 4-6 MiB slices: csv -4.55 %,
        // json -6.75 %, logs -5.90 %, a source tree -0.44 %, enwik8 +0.03 %. Both line
        // variants are compared by size, so a block they do not help keeps what it had.
        let line = (line_worth && effort >= 3).then(|| {
            let meter = work_meter.clone();
            s.spawn(move || {
                let _guard = crate::archive::progress::enter_meter_opt(meter);
                cm::encode_line_v23_block(filtered, cmp)
            })
        });
        let sharp = (line_worth && effort >= 3).then(|| {
            let meter = work_meter.clone();
            s.spawn(move || {
                let _guard = crate::archive::progress::enter_meter_opt(meter);
                line_sel(filtered)
            })
        });
        (
            primed.map(|h| h.join().ok()),
            line.map(|h| h.join().ok()),
            sharp.map(|h| h.join().ok()),
        )
    });
    if let Some(Some(p)) = primed {
        if p.len() < best.len() {
            best = p;
            primed_used = true;
        }
    }
    if let Some(Some(l)) = line {
        if l.len() < best.len() {
            best = l;
            primed_used = false;
        }
    }
    if let Some(Some(sh)) = sharp {
        if sh.len() < best.len() {
            best = sh;
            primed_used = false;
        }
    }
    // `ultra` primes from the anchor by construction, so a primed payload that won is an
    // anchor block; nothing else in that lane can be primed.
    (best, primed_used, primed_used)
}

/// Whether the line-aligned model is worth a full pass on this block.
///
/// A 192 KiB slice from the middle is coded twice at 2^20 tables - V11, which is what the
/// line model is V11 *plus*, and V23 itself - and the trial runs only if the slice says the
/// two contexts buy at least 0.3 %. The sample can only ever skip a pass, never a smaller
/// payload: the full block still goes through the candidate comparison, so `ultra` cannot
/// end up with a bigger archive either way. Measured cost of the trial: 0.05 s against the
/// 40-90 s the full pass costs on the corpora where it loses.
/// Whether the column-transposed lane is worth this block's second pass.
///
/// The transform is a permutation of the block (filter id 7) and it is worth 1.7 % and a
/// third of the coding time *on a fixed-schema table*; on anything else it declines
/// outright, and on data that merely looks tabular the project measured a stride
/// transpose as 17-53 % worse (an earlier sweep). So a 64 KiB slice from the middle is coded
/// both ways at 2^20 tables and the lane only runs when the slice says it wins by 0.3 %.
fn column_trial_worth_it(data: &[u8]) -> bool {
    const SAMPLE: usize = 64 << 10;
    if data.len() < (1 << 20) || crate::filters::column_encode(data).is_none() {
        return false;
    }
    let mid = data.len() / 2;
    let start = mid.saturating_sub(SAMPLE / 2);
    let end = (start + SAMPLE).min(data.len());
    let slice = &data[start..end];
    if crate::filters::column_encode(slice).is_none() {
        return false;
    }
    let mut p = cm::CmParams::max();
    p.mem_bits = 20;
    let plain = cm::encode_tuned_v25_line_block(slice, &p);
    let col = cm::encode_column_block(slice, &p);
    (col.len() as u64) * 1000 + (slice.len() as u64) * 3 < (plain.len() as u64) * 1000
}

/// Whether the column-context lane (method 82) is worth a full pass on this block.
///
/// Method 82 is method 78 plus four switches, and the largest of them - the column
/// contexts - is a line-shaped feature, so the two are coded on a 64 KiB slice from the
/// middle at 2^20 tables and the full pass runs only when 82 wins the *slice* by 0.3 %.
/// Same threshold, same shape and same argument as [`column_trial_worth_it`]: it can only
/// skip a pass, never a smaller payload, because method 78 stays a candidate and the
/// block is still compared by size.
///
/// Why it is needed at all: at the container this lane is `canterbury` -1.22 % and
/// `tree`/`enwik8`/`silesia` smaller, but on `csv` and `json` the archive is
/// **byte-identical** - another lane already wins those blocks - while the ungated eighth
/// pass cost `json` 172 s -> 255 s. The slice trial reads -1.29 % `canterbury`, -1.81 %
/// `tree`, -0.84 % `enwik8`, -0.38 % `silesia` against -0.19 % `json` and -0.23 % `csv`,
/// so it fires exactly on the four corpora where the pass pays.
fn line_col_trial_worth_it(data: &[u8]) -> bool {
    const SAMPLE: usize = 64 << 10;
    // Below two samples the whole block is cheaper to code twice than to reason about,
    // and a block this small is not what the lane is for.
    if data.len() < 2 * SAMPLE {
        return true;
    }
    let mid = data.len() / 2;
    let start = mid.saturating_sub(SAMPLE / 2);
    let end = (start + SAMPLE).min(data.len());
    let slice = &data[start..end];
    let mut p = cm::CmParams::max();
    p.mem_bits = 20;
    let plain = cm::encode_line_pair_block(slice, &p);
    let col = cm::encode_line_col_block(slice, &p);
    (col.len() as u64) * 1000 + (slice.len() as u64) * 3 < (plain.len() as u64) * 1000
}

/// Is this block made of short lines? One pass over 64 KiB, used as the cheap pre-gate in
/// front of [`pq_trial_worth_it`], which costs three encodes.
///
/// The threshold is 20 newlines per KiB, measured over the benchmark corpora: source trees
/// 24-27, silesia 16, enwik8 11, json 4. Prose paragraphs and binary records sit far below it,
/// and both gates have to pass before the PAQ lane is tried at all.
fn line_dense_sample(data: &[u8]) -> bool {
    const N: usize = 64 << 10;
    if data.len() < (4 << 20) {
        return false;
    }
    let start = (data.len() / 2).saturating_sub(N / 2);
    let s = &data[start..(start + N).min(data.len())];
    if s.is_empty() {
        return false;
    }
    let newlines = s.iter().filter(|&&b| b == b'\n').count();
    let printable = s
        .iter()
        .filter(|&&b| b == b'\t' || (b >= 0x20 && b < 0x7f))
        .count();
    newlines * 1024 >= s.len() * 20 && printable * 100 >= s.len() * 90
}

/// Should `max` spend a full PAQ pass on this block?
///
/// The PAQ lane is `ultra`'s model and normally far too expensive to offer below it, but it
/// wins outright on one data class: source code. Measured at 2^26 against the better of the
/// two `max` lanes - 2 MiB slices: tree -2.79 %, enwik8 +0.81 %, silesia +0.59 %, json
/// +7.56 %, binaries +8.99 % - and a 4 MiB tree block is **-5.42 %**, i.e. the advantage
/// grows with the block. A 64 KiB sample separates the classes with room to spare (tree
/// -1.19 %, enwik8 +1.56 %, silesia +1.96 %, canterbury +2.31 %, binaries +7.01 %, csv
/// +11.79 %, json +12.58 %), so 0.2 % is the margin: three encodes of 64 KiB, which is a
/// fraction of one block's CM time.
fn pq_trial_worth_it(data: &[u8]) -> bool {
    const SAMPLE: usize = 64 << 10;
    if data.len() < (1 << 20) || data.len() < SAMPLE {
        return false;
    }
    let start = (data.len() / 2).saturating_sub(SAMPLE / 2);
    let slice = &data[start..(start + SAMPLE).min(data.len())];
    let mut p = cm::CmParams::max();
    p.mem_bits = 20;
    let v20 = cm::encode_tuned_v20_pair_block(slice, &p).len();
    let v11 = cm::encode_tuned_v11_apm_block(slice, &p).len();
    let best = v20.min(v11);
    let pq_len = pq::encode_block(slice, 20).len();
    (pq_len as u64) * 1000 + (slice.len() as u64) * 2 < (best as u64) * 1000
}

fn line_trial_worth_it(data: &[u8]) -> bool {
    // 64 KiB, not more: the line model runs at roughly 0.4 MB/s, so every extra slice byte
    // is paid on blocks that turn out not to want the full pass (measured: a 192 KiB trial
    // added 4.5-5 % to `max` on enwik8 and the many-file corpus, where it declines).
    const SAMPLE: usize = 32 << 10;
    if data.len() < (1 << 20) {
        return true;
    }
    let mid = data.len() / 2;
    let start = mid.saturating_sub(SAMPLE / 2);
    let end = (start + SAMPLE).min(data.len());
    let slice = &data[start..end];
    let mut p = cm::CmParams::max();
    p.mem_bits = 20;
    let plain = cm::encode_tuned_v11_apm_block(slice, &p);
    let line = cm::encode_line_v23_block(slice, &p);
    // A margin, because a 32 KiB slice is noisy: without one, prose blocks pay for the full
    // pass to learn what the sample could have said.
    (line.len() as u64) * 1000 + (slice.len() as u64) * 3 < (plain.len() as u64) * 1000
}

// `line_structured`, the gate that decided when to pay for the V23 trial, went with it:
// the trial lost on every corpus the gate selected for.

/// Digits per hundred bytes, over a sample: the one statistic that tells the pair-counter
/// model's good cases from its bad ones.
///
/// Measured on the corpora at 2^26 against the V11 lane (ratio change, and the time it
/// costs): canterbury **+3.87 %** (0.6 % digits) for 1.36x, logs **+1.50 %** (25.4 %) for
/// 1.30x, csv **+0.88 %** (30.7 %) for 1.34x, json **-0.28 %** (15.3 %) for 1.50x. The
/// model wants text whose numbers are rare; where numbers are the structure, the wide lane
/// already models them better.
fn digit_pct(data: &[u8]) -> usize {
    let s = sample(data, 1 << 14);
    if s.is_empty() {
        return 0;
    }
    let digits = s.iter().filter(|b| b.is_ascii_digit()).count();
    digits * 100 / s.len()
}

/// Whether a block is prose: mostly letters and spaces, almost no digits.
///
/// This is the gate the PAQ-class lane needs, and it is measured rather than guessed.
/// Over the benchmark corpora, the fraction of bytes that are `[A-Za-z ]` and the
/// fraction that are digits separate the one corpus where that lane wins from the ones
/// where it loses:
///
/// | corpus | letters+space | digits | PAQ vs CM |
/// |---|---:|---:|---:|
/// | enwik8 | 85.0 % | 2.2 % | **+1.6 %** |
/// | smallfiles | 77.9 % | 4.8 % | - |
/// | tree | 71.0 % | 5.9 % | - |
/// | logs | 62.0 % | 25.4 % | -5.1 % |
/// | json | 54.4 % | 15.3 % | -5.5 % |
/// | csv | 53.3 % | 30.7 % | +0.0 % |
/// | silesia | 44.8 % | 10.1 % | -0.2 % |
///
/// At 80 % letters and 5 % digits only prose passes, which is exactly the measured win.
/// The cheaper test the chooser already had (`cm_candidate`, 60 % printable) cannot tell
/// prose from json or logs, and using it cost 5 % of ratio on both.
pub(crate) fn prose_like(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut letters = 0usize;
    let mut digits = 0usize;
    for &b in data {
        if b.is_ascii_alphabetic() || b == b' ' {
            letters += 1;
        } else if b.is_ascii_digit() {
            digits += 1;
        }
    }
    let n = data.len();
    letters * 100 >= n * 80 && digits * 100 <= n * 5
}

/// How much of a block looks like a copy of the previous one: per mille of the
/// sampled 24-byte runs that also occur in `history`.
///
/// Eight-byte matches are useless here (English proverbs hit 40 % on unrelated
/// text); 24 bytes is about where an LZ match becomes worth a reference. The
/// stride is 512 bytes, so a 32 MiB block costs ~65k probes and a 32 MiB
/// history ~65k inserts: sub-millisecond, and only paid on the ratio lane.
/// Does the dictionary actually pay? The coverage probe is a cheap pre-filter, but
/// a match inside the block's own window is already free, so the probe alone
/// cannot tell whether the *previous* block adds anything. This encodes a 512 KiB
/// slice of the block with the cheap greedy lane twice, once with the predecessor
/// as dictionary, and keeps the prefix only when it is at least 2 % smaller.
/// Does the XOR against the predecessor actually pay?
///
/// A snapshot series is decided on a 64 KiB sample: the block and its XOR are both
/// coded with the cheap fast coder, and the delta is taken only when it is at least
/// twice as small. That is a low bar on purpose - a near-duplicate is 10-50x
/// smaller - and it keeps ordinary blocks out of the path entirely.
fn prev_delta_wins(data: &[u8], history: &[u8]) -> bool {
    if history.len() < data.len() || data.len() < 4096 {
        return false;
    }
    const N: usize = 64 << 10;
    let n = data.len().min(N);
    let start = (data.len() - n) / 2;
    let raw = &data[start..start + n];
    let mut delta = raw.to_vec();
    // The XOR is the operation, not a check. It used to sit inside `debug_assert!`, which
    // does not even evaluate its argument in a release build: `delta` came back equal to
    // `raw`, the trial compared the sample with itself and never fired, so `FILTER_PREV` was
    // unreachable in every release build (and a release reader could not invert a block a
    // debug build had written - the assert there was a no-op too).
    if !filters::prev_xor(&history[start..], &mut delta) {
        return false;
    }
    let plain = fast::encode_block(raw, &fast::FastParams::fast());
    let with = fast::encode_block(&delta, &fast::FastParams::fast());
    with.len().saturating_mul(2) < plain.len()
}

/// The block XORed against its predecessor - what `FILTER_PREV` carries - or `None` when the
/// trial says the delta does not pay.
///
/// The XOR is an operation and not a check (see `prev_delta_wins`): the encoder and the
/// decoder both used to hold it inside `debug_assert!`, so a release build neither produced a
/// filter-6 block nor inverted one, and a release reader reported a correct such archive as
/// `entry content digest mismatch`.
fn prev_delta(data: &[u8], history: &[u8]) -> Option<Vec<u8>> {
    if !prev_delta_wins(data, history) {
        return None;
    }
    let mut delta = data.to_vec();
    filters::prev_xor(history, &mut delta).then_some(delta)
}

fn history_sample_gain(data: &[u8], history: &[u8]) -> bool {
    const N: usize = 512 << 10;
    if data.len() < 64 << 10 || history.len() < 4096 {
        return false;
    }
    let n = data.len().min(N);
    let start = (data.len() - n) / 2;
    let sample = &data[start..start + n];
    let p = lz::LzParams::greedy();
    let plain = lz::encode_block(sample, &p);
    let with = lz::encode_dict_block(sample, &p, history, 0);
    (with.len() as f64) < 0.98 * (plain.len() as f64)
}

pub fn long_match_coverage(data: &[u8], history: &[u8]) -> u32 {
    const K: usize = 24;
    const STEP: usize = 512;
    if data.len() < K || history.len() < K {
        return 0;
    }
    let tail = &history[history.len().saturating_sub(lz::MAX_DICT_BLOCK)..];
    let mut set: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut i = 0;
    while i + K <= tail.len() {
        set.insert(hash24(&tail[i..i + K]));
        i += STEP;
    }
    let mut hits = 0usize;
    let mut total = 0usize;
    let mut j = 0;
    while j + K <= data.len() {
        total += 1;
        if set.contains(&hash24(&data[j..j + K])) {
            hits += 1;
        }
        j += STEP;
    }
    if total == 0 {
        0
    } else {
        (hits * 1000 / total) as u32
    }
}

fn hash24(b: &[u8]) -> u64 {
    let mut x = 0xcbf29ce484222325u64;
    for &v in b {
        x ^= v as u64;
        x = x.wrapping_mul(0x100000001b3);
    }
    x
}

/// Cheap pre-check for the CM lane: the mixer loses on executables and on
/// already-compressed data, wins on text/records. The detector is deliberately
/// conservative — a block that is not clearly text skips the (very slow) trial.
/// Counter-table depth for the CM lane: 2^26 at `max`, 2^27 at `ultra`.
///
/// The table is one hash table that 22 contexts index every bit, so a 500 KB
/// block oversubscribes 2^26 slots and the extra capacity is not wasted: on
/// canterbury 2^27 is worth 480 bytes of a 363 KB archive (`kennedy.xls`
/// 19,609 -> 19,467, `plrabn12` +0.11 %, `lcet10` +0.13 %, `alice29.txt` +0.05 %)
/// and that is the difference between 0.06 % behind `zpaq -m5` and 0.06 % ahead.
/// It also doubles the declared per-block decoder memory to 128 MiB, and with 24
/// blocks in flight that measured 2,731 MiB of working set to compress a 2.8 MB
/// archive - so the ratio-first profile takes it and `max` does not. Every other
/// profile stays at 2^26 or lower.
/// `midfast`'s CM counter cap: 2^23 slots.
///
/// Measured on the nine-corpora pool at the shipped charge, against `mid`'s 2^26
/// (ratio / pooled pack MB/s): 2^26 6.3348 / 1.94, 2^25 6.2849 / 2.12, 2^24 6.2073 /
/// 2.78, 2^23 6.1031 / 2.94. The curve flattens at 2^23 because the pool stops being
/// table-bound there and the box's memory bandwidth takes over, which is why the cap is
/// not cut further. `CAT_CM_BITS` still pins any block's width for measurement.
pub const MIDFAST_MEM_BITS: u32 = 24;

/// Measurement hook (`CAT_MF_FAST=0`): drop the fast token-lane pass at `midfast`.
///
/// The lane keeps the pass (its payload feeds the 20:1 duplicate probe that keeps the CM
/// trial off a version series), so this arm exists to price the skip and to show what it
/// costs: `json` +12,254 B and a `versioned` whose blocks all take the trial.
fn midfast_keep_fast_lane() -> bool {
    static V: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(u8::MAX);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        u8::MAX => {
            let on = std::env::var("CAT_MF_FAST")
                .map(|v| v != "0")
                .unwrap_or(true);
            V.store(on as u8, std::sync::atomic::Ordering::Relaxed);
            on
        }
        v => v != 0,
    }
}

fn cm_mem_bits(profile: Profile, len: usize) -> u32 {
    // `midfast` takes 2^24. At 24 threads the pool plan can only run as many blocks as
    // their tables fit, so the cap was the binding constraint, not the CPU: priced on the
    // pool against a `mid` control in the same queue (an earlier benchmark,
    // 2 reps, drift-corrected to the published 2.69), 2^26 gives 6.3348 @ 1.00x,
    // 2^25 6.2849 @ 1.46x, 2^24 6.2073 @ 1.58x, 2^23 6.1031 @ 1.74x of `mid`'s speed.
    // 2^24 is shipped: it clears the band it exists for (ratio > 5.672 and pack > 3.33
    // MB/s, i.e. `7z -mx9`, `7z -mx5`, `zstd -19`) with +27 % speed margin and +9 % ratio
    // margin, where 2^23 trades another 1.7 % of ratio for speed a generator of wins does
    // not need. the earlier notes §8.
    let cap = if matches!(profile, Profile::Ultra) {
        27
    } else if matches!(profile, Profile::MidFast) {
        // Measurement hook (`CAT_MF_BITS=<16..26>`): price the cap without rebuilding.
        // The table size is declared in the payload, so an archive written under it
        // decodes without the variable set.
        match std::env::var("CAT_MF_BITS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
        {
            Some(v) => v.clamp(16, 26),
            None => MIDFAST_MEM_BITS,
        }
    } else {
        26
    };
    // Testing hook: `CAT_CM_BITS` pins the table size so two settings can be
    // measured in one build, interleaved. Same purpose as `CM_EXP` in
    // a measurement probe. A pinned size is declared in the payload as usual, so an
    // archive written with it decodes without the variable set.
    if let Ok(v) = std::env::var("CAT_CM_BITS") {
        if let Ok(v) = v.parse::<u32>() {
            return v.clamp(16, 30);
        }
    }
    // Measurement hook (`CAT_MID_BITS=<16..26>`): lower `mid`'s table *cap* only,
    // keeping the block-size-aware sizing below intact, so a small block keeps the
    // small table it would have had and only the blocks that sat at the cap move.
    // (`CAT_CM_BITS` pins every block outright, which would confound the measurement
    // on corpora with small blocks.) Read only for `Profile::Mid`; unset is the
    // shipped cap. An earlier sweep track B.
    let cap = if profile == Profile::Mid {
        std::env::var("CAT_MID_BITS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .map(|v| cap.min(v.clamp(16, 26)))
            .unwrap_or(cap)
    } else {
        cap
    };
    // Size the table to the block, not to the profile. The CM lane feeds 22
    // context inputs into this one table on every bit - about 176 probes per
    // byte - so a block wants slots roughly proportional to its own length.
    // A fixed 2^26 was charging an 11 KiB file for a 64 MiB table it cannot
    // fill (6000x its size), and paying the same on the decode side: the
    // `smallfiles` corpus (1722 files, 19 MB) packed in 59 s and extracted in
    // 57 s, i.e. the time was per-block setup rather than data. `ceil(log2(len))
    // + 7` keeps ~4 probes per slot on small blocks and reaches the profile cap
    // at half a megabyte, so nothing above that changes.
    // `+ 8` rather than `+ 7`: at `+ 7` a 152 KiB file dropped to 2^25 and the
    // canterbury ratio moved 7.7389 -> 7.7334, which is not worth the 6 % the
    // change buys. At `+ 8` every block from 128 KiB up keeps its profile table
    // exactly, and only genuinely tiny blocks shrink.
    //
    // The ratio profiles keep the profile-sized table: shrinking it below that
    // moved canterbury from 7.7389 to 7.7368 (its smallest files are 3.7 KiB and
    // 4.2 KiB), which is exactly the margin the corpus was won by.
    if matches!(profile, Profile::Max | Profile::Ultra) {
        // Measured, and rejected: sizing `max` by block (2^23 on an 8 MiB block)
        // packed json in 21.6 s instead of 25.7 s, but at 10.674 instead of 10.763,
        // and canterbury 4.6 s instead of 6.0 s at 7.635 instead of 7.739. A 1.1x
        // for half a percent of ratio is the wrong trade for the ratio profiles,
        // and the 1.40x the single-block probe showed does not survive the trip
        // through the container's block pool. `CAT_CM_BITS` can pin a size for
        // anyone retrying it.
        return cap;
    }
    let bits = (usize::BITS - len.max(1).leading_zeros()) + 8;
    bits.clamp(16, cap)
}

/// Is the CM lane offered this block at this profile? Three ways in, and one cap.
///
/// * `cm_candidate` - the block reads as text, where CM wins.
/// * inside `cm_cap` - the trial is cheap enough to run on a guess (4 MiB at
///   `mid`/`max`, the 64 MiB block ceiling at `ultra`).
/// * **executable**, at a ratio profile. CM+BCJ beats the LZ path on every
///   executable measured (bash.exe 2.642 -> 2.794, cargo.exe 3.361 -> 3.519,
///   git.exe 2.171 -> 2.206, the three DLLs by 6-15 %), so the size cap - which
///   exists to stop CM trials on media and archives, where CM loses - is the wrong
///   gate for an image. Measured on the binaries corpus: max 3.053 -> 3.407
///   (+11.6 %) for 4.5x the pack time, within 1.5 % of `ultra` at a quarter of its
///   time. `mid` keeps the old cap: its promise is speed, and this turns a 32 MiB
///   executable block from 8.8 s into 40 s.
///
/// The executable arm keys on [`looks_executable`] - the content judgement - and
/// **not** on `filter == FILTER_BCJ`. Keying it on the filter fused two different
/// decisions: a block whose 256 KiB BCJ gain sample said "no shrink" also lost its
/// CM trial and fell to LZ, i.e. one proxy measured with the fast lane demoted a
/// real executable out of the lane that pays 11.6 % on it. `the report` §10
/// item 5 records that two of eight binary blocks fail that sample gate.
///
/// **Measured effect on the nine benchmark corpora: none.** `binaries` at `max` writes a
/// byte-identical archive (9,407,717 B, and all four of its 8 MiB blocks already took the
/// CM lane under the old rule), and `csv` at `fast` and `balanced` is byte-identical, so
/// every block the old rule admitted is still admitted - the two blocks that fail the BCJ
/// sample are not in this corpus at this geometry. It is kept because the rule it replaces
/// asked the wrong question: an executable block over 4 MiB whose 256 KiB BCJ sample came
/// out a few bytes long was demoted out of the CM lane for a reason that says nothing about
/// whether CM would win.
/// Measurement hook (`CAT_BAL_CM=1`): admit a CM candidate at `balanced`.
///
/// Unset is the shipped behaviour, where `balanced` has no CM lane at all - the trial is
/// only ever reached from the ratio lanes' arm. Read once and cached. An earlier sweep phase 0b
/// prices the ratio a text-gated CM pass buys at `balanced`'s geometry before any profile
/// is built on it (the earlier notes).
fn bal_cm() -> bool {
    static V: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(u8::MAX);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        u8::MAX => {
            let on = std::env::var("CAT_BAL_CM")
                .map(|v| v == "1")
                .unwrap_or(false);
            V.store(on as u8, std::sync::atomic::Ordering::Relaxed);
            on
        }
        v => v != 0,
    }
}

fn cm_trial_admitted(data: &[u8], profile: Profile) -> bool {
    if data.len() > 64 << 20 {
        return false;
    }
    let cm_cap = if profile == Profile::Ultra {
        64 << 20
    } else {
        4 << 20
    };
    let exe_like = looks_executable(data) && matches!(profile, Profile::Max | Profile::Ultra);
    cm_candidate(data) || data.len() <= cm_cap || exe_like
}

pub fn cm_candidate(data: &[u8]) -> bool {
    if data.len() < 4096 {
        return false;
    }
    let s = sample(data, 1 << 14);
    let mut printable = 0usize;
    for &b in &s {
        if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b) {
            printable += 1;
        }
    }
    let printable_pct = printable * 100 / s.len().max(1);
    printable_pct >= 60 && !filters::sniff_executable(data)
}

/// Refuse a container filter this build cannot invert, before any payload is decoded.
///
/// `the format definition` §5.2 freezes twelve ids. Nine are inverted by [`decode_with_dict`]: NONE,
/// BCJ, BCJ2, BCJ3, REPLAY, DELTA_PREV, COLUMN, COLUMN_DELTA and TEXT. DELTA2, DELTA4 and
/// `UP` are reserved: no conforming writer emits them, so an archive that declares itself
/// readable and then carries one is damaged, and the three are `Corrupt` - the same
/// verdict as an id above [`FILTER_MAX`], and the rule a regression test pins end
/// to end.
///
/// `Unsupported` is deliberately *not* used here. Forward compatibility does not live
/// in a filter id: a writer that wants a new filter bumps the minor or sets a feature
/// bit, and the reader refuses both at the header (`format.rs`) before any block is
/// parsed. Inside an archive this build has already agreed to read, an id it cannot
/// invert is corruption and is reported as such.
///
/// This runs *before* the codec: a payload is never decoded under a filter that cannot
/// be undone, which is what §5.2 forbids ("never partially applied"). It was dropped
/// once when the reader's decode path was rewritten and the reserved-id test caught it,
/// which is why the call sits above `let start` where no arm can swallow it.
fn check_filter(filter: u8) -> Result<()> {
    match filter {
        FILTER_NONE
        | FILTER_BCJ
        | FILTER_BCJ2
        | FILTER_BCJ3
        | FILTER_TEXT
        | FILTER_REPLAY
        | filters::FILTER_PREV
        | FILTER_COLUMN
        | FILTER_COLUMN_DELTA => Ok(()),
        // Filter 2 (`records`) is reserved, not implemented. Its payload carries a
        // variable-length `CATR` header, so a reader cannot derive how many bytes to ask
        // the codec for from the block header - which is how this id was accepted here and
        // then died on a length mismatch instead of decoding. No writer has ever emitted it
        // (`choose_filter` has no arm that returns 2), so an archive that names it is
        // damage, and the format definition §5.2 lists it with 3, 4 and 5.
        FILTER_RECORDS => Err(Error::Corrupt(
            "block filter 2 (RECORDS) is reserved: no writer emits it, so this is damage",
        )),
        // `the format definition` §5.2's ids, spelled out: 3, 4 and 5. They are *not*
        // `filters::FILTER_DELTA2`/`FILTER_DELTA4`, which are the payload-internal
        // numbering (2 and 3) that `src/filters.rs:22` says disagrees with the
        // container's at 2..4. Matching the constants here refused ids 2 and 3 and let
        // 4 fall through to `Corrupt`, which is what the reserved-id tests catch.
        3 => Err(Error::Corrupt(
            "block filter 3 (DELTA2) is reserved: no writer emits it, so this is damage",
        )),
        4 => Err(Error::Corrupt(
            "block filter 4 (DELTA4) is reserved: no writer emits it, so this is damage",
        )),
        5 => Err(Error::Corrupt(
            "block filter 5 (UP) is reserved: no writer emits it, so this is damage",
        )),
        // Id 11 used to be refused here, by name, while this build had no container replay.
        // It is `FILTER_REPLAY` now and is inverted above with every other implemented id, so
        // the only ids this arm still names are the reserved ones - and the next free id is
        // only free until a filter takes it, which is why the refusal is a `_` and the table
        // in `the format definition` §5.2, not this match, is what says which ids exist.
        _ => Err(Error::Corrupt("unknown block filter id")),
    }
}

/// Install a filter's inverse as the block's bytes, without copying it twice.
///
/// The reader decodes every block into a fresh buffer (`archive::reader` builds a
/// `Vec::with_capacity(raw_len)` and calls [`decode_with_dict`] exactly once per block), so
/// `start` is 0 there and the assignment moves no bytes: the payload's allocation is
/// dropped and the block lands in the buffer the caller already owns. The old code
/// allocated a second buffer inside the inverse and then copied it back, i.e. two extra
/// passes of `raw_len` bytes per table block - which on csv at `fast` is the difference
/// between 27 ms and 20 ms per 20 MB of extraction.
///
/// A caller that appends to output it already holds takes the truncate-and-extend path
/// instead, so the function is safe for both shapes.
fn install_decoded(
    out: &mut Vec<u8>,
    start: usize,
    expected_len: usize,
    decoded: Vec<u8>,
) -> Result<()> {
    if decoded.len() != expected_len {
        out.truncate(start);
        return Err(Error::LengthMismatch {
            expected: expected_len,
            actual: decoded.len(),
        });
    }
    if start == 0 {
        *out = decoded;
    } else {
        out.truncate(start);
        out.extend_from_slice(&decoded);
    }
    Ok(())
}
/// Decode one payload into `out`, which must end up exactly `expected_len` bytes
/// longer. Any inconsistency is an error; `out` is rolled back on failure so a
/// caller never sees a half block.
pub fn decode(
    codec: u8,
    filter: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
) -> Result<()> {
    decode_with_dict(codec, filter, payload, out, expected_len, None, None)
}

/// Decode one payload that may reference `dict` as history (LZ method 5).
///
/// `transformed_len` is a length the block itself declared: how long its payload is *after*
/// the filter's forward transform, i.e. exactly what this codec has to produce before the
/// inverse filter maps it back onto `expected_len` (`BLOCK_FLAG_TRANSFORM_LEN`, an LEB128
/// varint in front of the payload, stripped by the reader). `None` means the block declared
/// nothing and the length is derived from `expected_len` as it always was.
///
/// The two lengths are separate parameters on purpose. `expected_len` is the *block's* length,
/// and filter id 7's arms add their fixed header to it; passing a declared transformed length
/// through that field would silently corrupt every column-filtered block, because the header
/// would be added to a number that already includes it.
pub fn decode_with_dict(
    codec: u8,
    filter: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    transformed_len: Option<usize>,
    dict: Option<&[u8]>,
) -> Result<()> {
    check_filter(filter)?;
    let start = out.len();
    // The length the codec has to produce. A block that declared one is taken at its word
    // here and checked twice: the codec below must produce exactly it, and the inverse filter
    // must then land on `expected_len` (the `LengthMismatch` after the filter match).
    let transposed_len = match transformed_len {
        Some(n) => n,
        // Filter 12's payload is shorter than the block, so its length is only knowable from
        // the block's own declaration. Without one the codec would be asked for `raw_len`
        // bytes it does not have - a length mismatch deep inside a decoder instead of the
        // rule that failed - so the filter refuses here (`the format definition` §5.2.1).
        None if filter == FILTER_TEXT => {
            return Err(Error::Corrupt(
                "text filter payload with no declared transformed length",
            ))
        }
        // Filter 11's container is a property of the streams inside the block, so its length
        // cannot be derived from `raw_len` either - the block is 1.16x the container on
        // `media`, and the direction of the difference is not even fixed. A block that names
        // id 11 without declaring that length is damage, and it is refused here rather than
        // handed to the codec as `raw_len` bytes, which would decode the wrong number of bytes
        // and only fail later, at the block digest.
        None if filter == FILTER_REPLAY => {
            return Err(Error::Corrupt(
                "replay filter payload with no declared transformed length",
            ))
        }
        // The column filter's payload is the transposed stream, which is the block plus a
        // fixed nine-byte header - so the lane's output length is known before decoding
        // and no new block-header field is needed.
        None if filter == FILTER_COLUMN => expected_len + filters::COLUMN_HEADER,
        None if filter == FILTER_COLUMN_DELTA => expected_len + filters::COLUMN_DELTA_HEADER,
        None => expected_len,
    };
    // `CAT_DEC_PROFILE`: which codec family spent the block's time. The split is taken
    // here because `decode_with_dict` is the one function every block payload goes
    // through, whatever the profile, so a stage table taken here covers `mid` and `max`
    // (whose blocks are CM) and every other lane beside them without a second instrument.
    let prof_c = if crate::archive::dec_prof::on() {
        Some(std::time::Instant::now())
    } else {
        None
    };
    let res = match codec {
        CODEC_STORE => {
            if payload.len() != transposed_len {
                return Err(Error::LengthMismatch {
                    expected: transposed_len,
                    actual: payload.len(),
                });
            }
            out.extend_from_slice(payload);
            Ok(())
        }
        CODEC_FAST => fast::decode_block(payload, out, transposed_len),
        CODEC_LZ => match dict {
            Some(d) => lz::decode_block_with_dicts(payload, out, transposed_len, &|_id| Some(d)),
            None => lz::decode_block(payload, out, transposed_len),
        },
        CODEC_CM => cm::decode_block_with_dicts(
            payload,
            out,
            transposed_len,
            &cm::CmParams::wide(),
            &|_| dict,
        ),
        // A history block hands the predecessor's raw bytes in; the payload's own method
        // byte says whether it was primed with them.
        CODEC_PQ => pq::decode_block_primed(payload, out, transposed_len, dict),
        other => Err(Error::Unsupported(match other {
            _ => "unknown block codec",
        })),
    };
    if let Some(t) = prof_c {
        let ns = match codec {
            CODEC_CM => &crate::archive::dec_prof::CM_NS,
            CODEC_LZ => &crate::archive::dec_prof::LZ_NS,
            CODEC_FAST => &crate::archive::dec_prof::FAST_NS,
            CODEC_PQ => &crate::archive::dec_prof::PQ_NS,
            _ => &crate::archive::dec_prof::OTHER_NS,
        };
        crate::archive::dec_prof::span(ns, t.elapsed());
    }
    if let Err(e) = res {
        out.truncate(start);
        return Err(e);
    }
    // `actual` is what the codec produced, not what it was given: every codec checks its
    // own length, so reaching this means one of them returned `Ok` with the wrong count,
    // and a message that quoted the payload would describe the input of a bug whose
    // symptom is the output. (The branch is unreachable by construction; it is an
    // assertion with a message, which is why no test can drive it.)
    let produced = out.len() - start;
    if produced != transposed_len {
        out.truncate(start);
        return Err(Error::LengthMismatch {
            expected: transposed_len,
            actual: produced,
        });
    }
    let prof_f = if crate::archive::dec_prof::on() {
        Some(std::time::Instant::now())
    } else {
        None
    };
    match filter {
        FILTER_NONE => {}
        FILTER_BCJ | FILTER_BCJ2 | FILTER_BCJ3 => undo_filter(filter, &mut out[start..]),
        filters::FILTER_PREV => {
            let reference = dict.ok_or(Error::Corrupt("prev filter without history"))?;
            if reference.len() < expected_len {
                return Err(Error::Corrupt("prev filter reference too short"));
            }
            out.truncate(start + expected_len);
            // The inverse is the XOR itself. It was written as a `debug_assert!`, which a
            // release build does not evaluate: a block a debug build had written came back
            // as the *delta* - right length, wrong bytes - and only the entry digest noticed,
            // far from the block. The length is already checked above, so a `false` can only
            // mean a caller broke that check; refuse rather than return filtered bytes.
            if !filters::prev_xor(reference, &mut out[start..]) {
                return Err(Error::Corrupt("prev filter reference too short"));
            }
        }
        FILTER_RECORDS => {
            let decoded = records::decode(&out[start..], expected_len)?;
            install_decoded(out, start, expected_len, decoded)?;
        }
        FILTER_COLUMN | FILTER_COLUMN_DELTA => {
            // The payload decoded to `raw_len + header` bytes (the transposed stream,
            // which carries that fixed header); the inverse must land back on the
            // block's own length.
            let decoded = if filter == FILTER_COLUMN {
                filters::column_decode(&out[start..])
            } else {
                filters::column_delta_decode(&out[start..])
            }
            .ok_or(Error::Corrupt("column filter payload is not a table"))?;
            install_decoded(out, start, expected_len, decoded)?;
        }
        FILTER_TEXT => {
            // The coder produced the *transformed* stream (the reader took the length from
            // the block's own varint), so the inverse has to land the block's own length:
            // `install_decoded` is what checks that it did, and it refuses a stream whose
            // dictionary does not reproduce the block exactly.
            let decoded = crate::textdict::decode(&out[start..]).ok_or(Error::Corrupt(
                "text transform payload is not a text stream",
            ))?;
            install_decoded(out, start, expected_len, decoded)?;
        }
        FILTER_REPLAY => {
            // `crate::replay::invert` rebuilds exactly the file the container came from, and
            // it refuses a container that declares anything but `expected_len` - which is the
            // only number this arm has to hand it, and the check that keeps it from allocating
            // a buffer the payload does not carry.
            let decoded = crate::replay::invert(&out[start..], expected_len).map_err(|_| {
                Error::Corrupt("replay filter payload is not a container for this block")
            })?;
            install_decoded(out, start, expected_len, decoded)?;
        }
        other => {
            // `the format definition` §5.2: a filter that cannot be reproduced is corruption. An
            // unknown id used to fall through to the BCJ-inverse helper and decode as
            // raw bytes, i.e. silent garbage with a valid block checksum.
            out.truncate(start);
            return Err(Error::Corrupt({
                let _ = other;
                "unknown block filter id"
            }));
        }
    }
    if let Some(t) = prof_f {
        crate::archive::dec_prof::span(&crate::archive::dec_prof::FILTER_NS, t.elapsed());
    }
    // Whatever the filter did, the block is `expected_len` bytes. A declared transformed
    // length says what the *codec* produced, not what the reader hands on, so a block whose
    // filter does not map the declared length back onto the block's own length is corruption
    // - and without this check the caller would digest and write a buffer of the declared
    // size in place of the block, which is the "right checksum, wrong bytes" trap the length
    // field exists to close. Every filter arm above already lands on `expected_len`, so this
    // is unreachable for an archive that declared nothing.
    let produced = out.len() - start;
    if produced != expected_len {
        out.truncate(start);
        return Err(Error::LengthMismatch {
            expected: expected_len,
            actual: produced,
        });
    }
    Ok(())
}

/// The balanced LZ operating point.
///
/// The binary-tree finder is the default candidate here. On this container's
/// blocks it measured 10.45 s for 0.85 MB of repetitive text against 1.41 s for
/// `max()`'s hash chains, and produced 21,000 bytes *more* on the same block, so
/// the tree is not the right finder here. We start from the chain configuration
/// and take the cheap parse: one DP slot, no alternate parses, no literal
/// mixture. `max()` keeps the six-slot parse and the mixture.
pub fn lz_balanced() -> lz::LzParams {
    let mut p = lz::LzParams::max();
    p.dict_size = 64 << 20;
    p.depth = 32;
    p.nice_len = 128;
    p.skip_len = 32;
    p.optimal = true;
    p.price_refresh = 1 << 13;
    // The sparse 8-byte chain at 32 nodes, not 64. An earlier sweep priced this point in work
    // rather than in time - 99,566,272 nodes against 130,469,955 on a 4 MiB enwik8 block,
    // i.e. **-24 %** of the walk an earlier sweep identified as the whole cost of the parse - and
    // costed it at +0.147 % of archive bytes over six corpora, inside the 0.5 % a speed
    // win is allowed to spend; its clock was never obtained (the series was killed
    // twice by a contended box), so it was left open rather than claimed. An earlier sweep settled
    // it with CPU-time pairs, which do not move with the neighbours:
    //
    // | arm | pack wall min/med, d% | pack CPU min/med, d% | 42 pairs, CPU median | bytes |
    // |---:|---:|---:|---:|---:|
    // | `long_depth` 32 | +6.5..+15.7 / +7.7..+14.2 | +2.9..+17.6 / +4.8..+21.7 | **+8.65 %** (stderr 1.46) | **+0.147 %** |
    // | `long_depth` 48 | +1.1..+12.7 / +2.2..+16.0  | +1.2..+14.6 / +0.7..+6.9  | **+3.82 %** (stderr 1.74) | +0.084 % |
    //
    // Six quick-tier corpora, seven alternating pairs each against the shipped 64 (five
    // for 48), one archive per arm per rep. 32 buys 2.3x what 48 buys for 1.75x the
    // bytes, so the deeper point was taken; both are inside the budget, and the same
    // window's null control (the same binary in both slots, 30 pairs) reads **+0.6 %**.
    // The cost is not spread evenly: `json` is +0.90 % of archive on its own, `tree`
    // +0.42 %, `smallfiles` +0.36 %, `canterbury` +0.19 %, `binaries` +0.02 % and
    // `versioned` byte-identical, which is why the pooled figure is the one quoted and
    // the per-corpus table is in the earlier notes. An earlier sweep had already
    // refused the other direction (`long_depth` 128: -0.181 % of bytes for +31 % nodes).
    p.long_depth = Some(32);
    p.use_bt = false;
    // The coder changes of an earlier sweep, measured one at a time on canterbury+json+
    // tree+enwik8+smallfiles at 24 threads (pooled ratio, then pack and extract
    // MB/s; the base is the operating point this replaced - the measurement log §2.121):
    //
    // | step | ratio | pack | extract |
    // |---|---|---:|---:|---:|
    // | base (LZMA point: shift-5 rates, plain literal tree, `fast_lengths`) | 4.4016 | 7.16 | 98.7 |
    // | + length model over the full position-state set | 4.4321 | 7.30 | 97.6 |
    // | + three-input literal mixture | 4.4485 | 7.61 | 93.6 |
    // | + secondary estimation (SSE/APM) | 4.4547 | 7.08 | 86.4 |
    // | + two distance-price slots in the parser | 4.4612 | 6.80 | 90.0 |
    //
    // -1.35 % of bytes for -5 % of pack and -9 % of extract. The length model and
    // the mixture are free in time, the APM is the whole extract cost and buys
    // 0.14 % of it, and the second price slot only sharpens the parse.
    p.fast_lengths = false;
    p.lit_mix = true;
    p.lit_mix_inputs = 3;
    p.lit_sse = true;
    p.dp_slots = 2;
    // The price pair, and why it is a *pair*. The parse priced one literal table
    // under a 20 % over-charge (`literal_price_percent`) while the coder emitted a
    // blend of three refined by an APM, and it charged every far distance a
    // deliberate 64-unit over-charge. The two compensated for each other, and for
    // the wrong literal. `3392d86` priced the literal exactly (`price_literal_pmix`)
    // and removed the distance over-charge, and lost ratio: `mid`/`max` never read
    // either price, but `balanced` asked for a *correct* distance term, and a
    // heuristic parse over prices that are low elsewhere reads that as "far matches
    // are cheap". `adv/lanes` restored the over-charge and kept the exact literal,
    // which was better than both. An earlier sweep finished the thought: with the literal
    // priced exactly, the *multiplier* is the remaining fudge, and dropping it
    // together with the over-charge is the corner of the grid.
    //
    // Measured, `balanced`, harness quick-tier slices, pooled archive bytes over the
    // ten tuning corpora, against 14,260,156 B for the shipped (120, 64):
    //
    // | multiplier | bias 0 | bias 16 | bias 64 |
    // |---:|---:|---:|---:|
    // | 90 | 14,197,682 | | |
    // | 95 | 14,182,420 | | |
    // | 100 | **14,179,779** | 14,178,865 | 14,311,918 |
    // | 105 | 14,175,825 | | |
    // | 110 | 14,221,408 | | 14,267,914 |
    // | 120 | 14,317,229 | | 14,260,156 |
    //
    // (100, 0) is -0.564 % there, and it holds off the tuning slices: -0.539 % on the
    // eight full trees (`csv` -1.84 %, `canterbury` -1.13 %, `versioned` -0.74 %,
    // `smallfiles` -0.64 %, `json` -0.44 %, `binaries` -0.39 %, `tree` -0.39 %,
    // `logs` -0.09 %) and -0.390 % on 32 MiB prefixes of `enwik8`/`silesia`. 105 and
    // bias 16 are 0.03 % and 0.006 % smaller than (100, 0) and split by corpus (105
    // wins on the table-shaped three and loses on all seven text corpora), which is
    // noise rather than a tuning point: 100 and 0 are the two values that mean
    // something. Encoder-only - the coder is untouched, so this moves the archive a
    // given input produces and changes nothing a reader can see.
    p.literal_price_percent = 100;
    p.dist_price_bias = 0;
    // The 4-byte chain is walked only inside 64 KiB.
    //
    // `balanced` searches two hash chains per position: an 8-byte one (64 nodes,
    // `long_depth`) that reaches long matches across the window, and a 4-byte one (32
    // nodes, `depth`) for short, near ones. The 8-byte chain runs first, so by the
    // time the 4-byte walk starts the frontier already holds whatever long match
    // exists, and a 4-byte node can only add a candidate by beating that length - which
    // a far 4-byte collision almost never does. Measured with the `probe-stats`
    // counters, nodes visited per position on an 8 MiB `cargo.exe` block: 36.9
    // unbounded, 30.9 at 64 KiB, 20.2 with the 4-byte walk reduced to one node. The
    // frontier those nodes buy is worth 0.05 candidates per position: 1.913 unbounded
    // against 1.859, i.e. 309 node visits per extra candidate. Archive bytes, whole
    // quick-tier corpora, `--profile balanced`: this point costs +0.017 % pooled
    // (`binaries` +0.079 %, `logs` +0.078 %, `enwik8` +0.069 %, `tree` +0.067 %,
    // `smallfiles` +0.063 %, `canterbury` +0.033 %, `media` +0.002 %; `silesia`
    // -0.052 %, `csv` -0.055 %, `versioned` -0.035 %, `json` -0.005 %). The ladder,
    // same run: 96 KiB +0.013 %, 128 KiB +0.011 %, 256 KiB +0.010 %, 1 MiB +0.005 %,
    // and one node +0.156 %, so 64 KiB takes most of the work saving before the cost
    // curve turns steep.
    //
    // What it buys, pack wall time per corpus at `-T 24`, interleaved A/B, min of N:
    // `versioned` -33.8 %, `logs` -27.4 %, `json` -22.6 %, `tree` -19.5 %, `silesia`
    // -15.6 %, `canterbury` -12.0 %, `enwik8` -10.3 %, `csv` -9.7 %, `binaries`
    // -4.1 %. Every corpus is faster, which is the point: the bound can only remove
    // pointer chases, and the parse is what `balanced`'s pack time is made of (on an
    // 8 MiB block the price snapshot is 0.2 % and the range coder 0.9 % of 29.8 s).
    p.h4_dist = 64 << 10;
    lz_parse_hook(p)
}

/// Measurement hook (an earlier sweep): replace the DP parse with a cheap one, at the same coder.
/// Encoder-only, so no archive's *decoder* depends on it.
///
/// The doc above says the parse is what `balanced`'s pack time is made of (the price
/// snapshot 0.2 % and the range coder 0.9 % of an 8 MiB block's 29.8 s), and the round-36
/// question is exactly what a cheaper parse costs in bytes and buys in seconds. `CAT_LZP`
/// names the arm:
///
/// * unset / `dp` - shipped: `lz_balanced()`'s DP parse, unchanged;
/// * `greedy` - [`greedy_parse`] at depth 32, the point `fastplus` ships;
/// * `g4` / `g8` / `g16` - the same at depth 4 / 8 / 16, the cheap end of the curve;
/// * `dp8` / `dp16` - the shipped DP parse with `depth` cut and the sparse chain dropped,
///   which prices the candidate walk rather than the DP itself.
fn lz_parse_hook(p: lz::LzParams) -> lz::LzParams {
    // Read once per process, like every other hook in this file (`xwin_mode`, `mid_s2`):
    // the function runs per block, and an environment read per block is a lock and an
    // allocation on a path that is otherwise arithmetic.
    static ARM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let arm = ARM.get_or_init(|| std::env::var("CAT_LZP").unwrap_or_default());
    match arm.as_str() {
        "greedy" => greedy_parse(p, 32),
        "g4" => greedy_parse(p, 4),
        "g8" => greedy_parse(p, 8),
        "g16" => greedy_parse(p, 16),
        "dp8" | "dp16" => {
            let mut p = p;
            p.depth = if arm == "dp8" { 8 } else { 16 };
            p.long_depth = None;
            p
        }
        _ => p,
    }
}

/// `p` with the price-weighted DP parse replaced by the one-step-lazy hash-chain parse at
/// `depth` 4-byte chain steps, and **nothing else touched**.
///
/// The coder is untouched, which is the point: `lit_mix`, `lit_sse`, the length model and
/// the price pair stay at whatever the caller's operating point set them to, so this
/// function's byte delta is the parse's alone. `long_depth` goes to `None` because the
/// sparse 8-byte chain exists to feed DP frontiers; on a greedy walk it was measured at
/// depth 8 and 16 for less than the chain's time is worth (the earlier notes §3).
fn greedy_parse(mut p: lz::LzParams, depth: u32) -> lz::LzParams {
    p.optimal = false;
    p.long_depth = None;
    p.nice_len = 32;
    p.skip_len = 8;
    p.depth = depth;
    p
}

/// The `fastplus` operating point: `lz_balanced`'s coder, filters and 64 MiB window, with
/// the cheap parse instead of the DP.
///
/// Why the parse is the knob: on an 8 MiB block the price snapshot is 0.2 % and the range
/// coder 0.9 % of `balanced`'s 29.8 s (`lz_balanced`'s own note), so the parse *is* the
/// profile's pack time. Measured on the nine-corpora pool, 3 reps, medians, one queue:
/// 5.2527 at 12.14 MB/s for the DP, 4.6948 at 37.90 MB/s for this parse, 4.5631 at
/// 50.17 MB/s once the word pass is behind the 80 % gate (the earlier notes §3).
pub fn lz_fastplus() -> lz::LzParams {
    greedy_parse(lz_balanced(), 32)
}

/// The max LZ operating point: the strong parse, but not a 1024-deep walk.
///
/// A 1024-deep walk measured 109 s on an 8 MiB text block against 15 s for this
/// configuration at 1.8 % larger, and the max profile also runs the CM lane on
/// text/records, where CM is what actually wins. Spending three quarters of the
/// profile's time on a parse whose output CM beats is not a trade; this is.
pub fn lz_max() -> lz::LzParams {
    let mut p = lz::LzParams::max();
    p.dict_size = 256 << 20;
    p.depth = 64;
    p.long_depth = Some(128);
    p.nice_len = 273;
    p.skip_len = 16;
    p.optimal = true;
    p.price_refresh = 1 << 13;
    p.use_bt = false;
    p.fast_lengths = false;
    p.lit_ctx_bits = 6;
    p.lit_mix = true;
    p.lit_mix_inputs = 3;
    p.lit_sse = true;
    p.dp_slots = 3;
    p
}

/// The full LZ pass of the ratio ladder, with a measurement hook
/// (`CAT_MID_LZ=greedy`): `mid` uses the greedy parse instead of the DP parse
/// (`lz_max`). Unset is the shipped `lz_max`; the hook is read only for
/// `Profile::Mid`, so every other profile is inert whether or not the variable is
/// set. Like every candidate skip it changes which payload wins a block, never a
/// payload's bytes - both parses are unmodified encoders and the smaller payload
/// still wins - so a hooked archive decodes with the shipped decoder. An earlier sweep
/// track B prices what the DP parse buys at `mid`.
/// An earlier sweep buildB: how much better than greedy the DP parse can be, in percent.
///
/// The DP parse is the single most expensive non-CM step of a `mid` block, and its
/// whole value over the greedy parse is a better parse at the same coder. Measured on
/// the corpora where it was priced (the earlier notes §2.2), greedy ->
/// DP is 541,221 -> 496,532 B on canterbury's 2.81 MB block (-8.3 %), 443,715 ->
/// 384,208 on 2.00 MB of csv (-13.4 %) and 182,085 -> 161,119 on 1.37 MB of logs
/// (-11.5 %). The gate below is built on the worst of those: a block whose greedy
/// payload is already more than this far behind the CM trial cannot be rescued by the
/// DP parse, because the parse cannot close a gap larger than the gap greedy->DP.
fn dp_max_gain_pct() -> usize {
    static V: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        0 => {
            let v = std::env::var("CAT_MID_DPGAIN")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(15)
                + 1;
            V.store(v, std::sync::atomic::Ordering::Relaxed);
            v - 1
        }
        v => v - 1,
    }
}

/// `CAT_MID_SPEED` tokens -> bit set. 1 gate, 2 s2, 4 cm-only, 8 the token-lane
/// guard used with cm-only. `none`/empty is the shipped behaviour.
fn mid_speed_bits(v: &str) -> usize {
    let has = |t: &str| v.split(',').any(|p| p.trim() == t);
    (if has("gate") { 1usize } else { 0 })
        | (if has("s2") { 2 } else { 0 })
        | (if has("cm") { 4 } else { 0 })
}

/// The CM-only arm: `mid` pays the greedy probe and the DP parse only where the LZ
/// lane can actually win the block.
///
/// the earlier notes §1.2: at `mid` the LZ lane wins **41,228 B of a 52,285,189 B**
/// pooled archive - 0.079 %, and all of it on `versioned`, whose blocks are snapshots
/// of one another. Against that, the DP parse is 20-25 % of `mid`'s codec wall on
/// csv/canterbury (`d1` §2.2) and the greedy pre-pass exists only to price it. So the
/// lane is kept on the two classes it owns and dropped everywhere else:
///
/// * blocks with a history prefix - the `use_history` arm above, untouched;
/// * blocks the token lane already took past 20:1. That probe has *already run* (its
///   payload is in hand before this match), so the guard is free, and 20:1 is the same
///   bound the shipped `lz_is_decisive` uses for "this is a copy of data the archive
///   holds".
///
/// Every other block is CM only. Nothing here can make a block larger than the token
/// lane's own payload, because CM is still compared against it by size.
fn mid_cm_only() -> bool {
    static V: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        usize::MAX => {
            // SHIPPED: the CM-only arm is the default for `mid`. The LZ lane wins 41,228 B
            // of a 52,285,189 B pooled archive there (0.079 %, all of it `versioned`), so
            // paying the DP parse on every block buys 0.00008 % of ratio for a fifth of the
            // preset's pack time. `CAT_MID_SPEED=off` restores the previous ordering exactly
            // (byte-identical archives, verified); `gate`/`s2` are the other arms.
            let v = std::env::var("CAT_MID_SPEED").unwrap_or_else(|_| "cm".to_string());
            let bits = if v.trim() == "off" {
                0
            } else {
                mid_speed_bits(&v)
            };
            V.store(bits, std::sync::atomic::Ordering::Relaxed);
            bits & 4 != 0
        }
        v => v & 4 != 0,
    }
}

/// An earlier sweep buildB arms, from `CAT_MID_SPEED`. Bit 0 = the DP content gate (the CM trial
/// runs first on every block and the DP parse is skipped when it cannot win); bit 1 =
/// the DP parse runs concurrently with the CM trial. `off` reproduces the shipped
/// behaviour exactly, which is what the byte-identity check compares against.
fn mid_gate() -> bool {
    static V: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        usize::MAX => {
            let v = std::env::var("CAT_MID_SPEED").unwrap_or_default();
            V.store(mid_speed_bits(&v), std::sync::atomic::Ordering::Relaxed);
            V.load(std::sync::atomic::Ordering::Relaxed) & 1 != 0
        }
        v => v & 1 != 0,
    }
}

/// The DP∥CM arm (bit 1 of `CAT_MID_SPEED`).
fn mid_s2() -> bool {
    static V: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
    match V.load(std::sync::atomic::Ordering::Relaxed) {
        usize::MAX => {
            let v = std::env::var("CAT_MID_SPEED").unwrap_or_default();
            V.store(mid_speed_bits(&v), std::sync::atomic::Ordering::Relaxed);
            V.load(std::sync::atomic::Ordering::Relaxed) & 2 != 0
        }
        v => v & 2 != 0,
    }
}

fn lz_ratio_parse(profile: Profile, filtered: &[u8]) -> Vec<u8> {
    if profile == Profile::Mid
        && std::env::var("CAT_MID_LZ")
            .map(|v| v == "greedy")
            .unwrap_or(false)
    {
        lz::encode_block(filtered, &lz::LzParams::greedy())
    } else {
        lz::encode_block(filtered, &lz_max())
    }
}

/// The stored-byte checksum used by the container.
pub fn stored_digest(payload: &[u8]) -> u64 {
    xxh64(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_names_round_trip_and_alias_canonical_spellings() {
        let ladder = [
            (Profile::Fastest, "fastest"),
            (Profile::Fast, "extra fast"),
            (Profile::FastPlus, "fast"),
            (Profile::Balanced, "balanced"),
            (Profile::MidFast, "medium"),
            (Profile::Mid, "high"),
            (Profile::Max, "extra high"),
            (Profile::Ultra, "max"),
        ];
        for (profile, name) in ladder {
            assert_eq!(profile.name(), name);
            assert_eq!(Profile::from_name(name), Some(profile));
            assert_eq!(Profile::from_name(&name.replace(' ', "-")), Some(profile));
            assert_eq!(Profile::from_name(&name.replace(' ', "_")), Some(profile));
            assert_eq!(Profile::from_name(&name.to_uppercase()), Some(profile));
        }
        // The old names that do not collide with a new one still parse to the same
        // profile; `fast` and `max` now name the presets the ladder gives them.
        assert_eq!(Profile::from_name("fastplus"), Some(Profile::FastPlus));
        assert_eq!(Profile::from_name("midfast"), Some(Profile::MidFast));
        assert_eq!(Profile::from_name("mid"), Some(Profile::Mid));
        assert_eq!(Profile::from_name("ultra"), Some(Profile::Ultra));
        assert_eq!(Profile::from_name("fast"), Some(Profile::FastPlus));
        assert_eq!(Profile::from_name("max"), Some(Profile::Ultra));
        assert_eq!(Profile::from_name("fastestest"), None);
        assert_eq!(Profile::from_name(""), None);
    }

    /// The fast lane spends a whole pass on the word transform before it has any
    /// candidate to compare it against, so that pass is admitted by `wordiness` rather
    /// than arbitrated by size (`WORDINESS_MIN`). The threshold is only defensible if the
    /// two clusters it separates really are far apart, so this pins both ends of it: a
    /// word-repetitive block must clear it, and dense binary - the data the transform
    /// cannot pay on, and the reason the test exists - must not.
    #[test]
    fn the_fast_word_lane_is_admitted_on_text_and_refused_on_dense_binary() {
        let mut text = Vec::new();
        while text.len() < 256 * 1024 {
            text.extend_from_slice(b"the compressor initialise the dictionary entries ");
        }
        let sample = &text[..text.len().min(filters::WORDINESS_SAMPLE)];
        let scored = filters::wordiness(sample);
        assert!(
            scored >= filters::WORDINESS_MIN,
            "text scored {scored} against a {} threshold",
            filters::WORDINESS_MIN
        );

        // Every byte value, uniformly: no run of three letters to speak of, which is
        // exactly `media` (17-25) and fifteen of `binaries`' sixteen blocks (0-142).
        let mut dense = Vec::with_capacity(256 * 1024);
        let mut x = 0x9E37_79B1u32;
        while dense.len() < 256 * 1024 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            dense.push((x >> 7) as u8);
        }
        let sample = &dense[..dense.len().min(filters::WORDINESS_SAMPLE)];
        let scored = filters::wordiness(sample);
        assert!(
            scored < filters::WORDINESS_MIN,
            "dense binary scored {scored} against a {} threshold",
            filters::WORDINESS_MIN
        );
    }

    /// The pool plan is the promise: whatever it admits must fit the budget it was given,
    /// and it must never ask for less than one block and one candidate (a budget too small
    /// for even that degrades to serial, it does not refuse).
    #[test]
    fn the_pool_plan_never_admits_more_than_the_budget() {
        // 2 MiB rather than 256 KiB so the CM table floor (2^16 slots) is the real cost.
        let block_sizes = [1usize << 20, 8 << 20, 32 << 20, 64 << 20];
        let budgets = [
            16u64 << 20,
            128 << 20,
            512 << 20,
            1 << 30,
            4 << 30,
            16 << 30,
        ];
        for profile in [
            Profile::Fast,
            Profile::Balanced,
            Profile::Mid,
            Profile::Max,
            Profile::Ultra,
        ] {
            for &block in &block_sizes {
                for threads in [1usize, 4, 16, 24] {
                    for &budget in &budgets {
                        let plan = plan_pool(profile, block, threads, budget);
                        assert!(plan.window >= 1, "{profile:?} {block} {budget}");
                        // The bound is the candidate set, which is what `wave_cost`
                        // prices: `ultra` runs nine since methods 80/81 joined 78 and
                        // the column lane, and a plan may hold every one of them
                        // when the block is small enough for that many tables to fit.
                        assert!(
                            (1..=cm_candidate_count(profile)).contains(&plan.cm_tables),
                            "{profile:?} {block} {budget}: {} tables",
                            plan.cm_tables
                        );
                        let fits = (plan.window as u64) * plan.per_block <= budget;
                        // One block with one pass is the floor the plan may not go
                        // below, and `ultra`'s widest single pass is the 2^28 lane -
                        // pricing this at a narrow pass would call a budget adequate
                        // that cannot hold even one wide table, and the plan would then
                        // 'not fit' a budget it is right to serialise against.
                        let one_block_alone =
                            BLOCK_FIXED_BYTES + 3 * block as u64 + wave_cost(profile, block, 1);
                        assert!(
                            fits || budget < one_block_alone,
                            "{profile:?} block {block} threads {threads} budget {budget}:                              window {} x {} does not fit",
                            plan.window,
                            plan.per_block
                        );
                        // The plan may never ask for more simultaneous passes than the
                        // profile offers, whatever the budget: past that, the rest run in
                        // the next batch (a candidate slack of 0 would mean "all at once").
                        assert!(
                            plan.cm_tables <= cm_candidate_count(profile),
                            "{profile:?}: {} passes for a {}-candidate profile",
                            plan.cm_tables,
                            cm_candidate_count(profile)
                        );
                    }
                }
            }
        }
    }

    /// `mid`'s block holds **one** two-byte lane, and the pool has to charge exactly that.
    ///
    /// It charged a pair lane plus a single-slot lane - the two-candidate set - while
    /// shipping one pass since an earlier sweep, so 268 MiB of the 560 it reserved was a table the
    /// profile never allocates. The charge is the pool's promise and `seal_block`'s
    /// reservation, so over-pricing it is not a safety margin: it is cores left idle. At
    /// 24 threads and the default 4 GiB budget that planned 7 blocks where 14 fit, and the
    /// pool ran 7 of 24 workers (the earlier notes section 2a).
    /// `max` and `ultra` keep the old arithmetic on purpose (`max` really runs two pair
    /// lanes on the prose blocks that take the second mixer layer, and `ultra`'s figure is
    /// what keeps its peak inside the budget), so this test pins the difference rather than
    /// a general rule. It is **not** weakened from the old numbers: it now checks the one
    /// candidate *and* that the pair lane is no longer charged, at a stricter equality.
    #[test]
    fn mid_pool_charge_is_its_one_candidate_set() {
        let block = 2usize << 20;
        let budget = 4u64 << 30;
        let fixed = BLOCK_FIXED_BYTES + 2 * block as u64;
        let bits = cm_mem_bits(Profile::Mid, block);
        let pair = cm::candidate_bytes(bits, false, true);
        let single = cm::candidate_bytes(bits, false, false);
        assert!(single < pair, "the merged pair slot is the dearer lane");

        let plan = plan_pool(Profile::Mid, block, 24, budget);
        assert_eq!(plan.cm_tables, 1, "mid runs one pass at the shipped effort");
        assert_eq!(
            plan.per_block,
            fixed + single,
            "one single-slot lane, and not the pair the second candidate would have held"
        );
        assert!((plan.window as u64) * plan.per_block <= budget);
        // 4 GiB / 280 MiB (at a 2 MiB block) = 14 blocks, each running one pass: the number
        // is the *worker* count now, because there is no second pass to spend it on.
        assert_eq!(plan.window, 14, "4 GiB holds fourteen one-pass mid blocks");
        assert_eq!(plan.window * plan.cm_tables, 14);

        // The profiles that really do hold two pair lanes keep two pair lanes.
        let max_block = 8usize << 20;
        let mx = plan_pool(Profile::Max, max_block, 24, budget);
        let mx_pair = cm_one_bytes(Profile::Max, max_block);
        assert_eq!(mx.cm_tables, 2);
        assert_eq!(
            mx.per_block,
            BLOCK_FIXED_BYTES + 2 * max_block as u64 + 2 * mx_pair
        );
        let ul = plan_pool(Profile::Ultra, 64 << 20, 24, budget);
        let ul_pair = cm_one_bytes(Profile::Ultra, 64 << 20);
        let ul_bits = cm_mem_bits(Profile::Ultra, 64 << 20);
        let ul_wide = cm::candidate_bytes(ul_bits + 1, true, true);
        // `ultra` also holds the timestamp lane's transformed body - one more block's
        // worth, built before its pass and dropped after it - so its fixed term is three
        // blocks and not the two every other profile pays.
        //
        // Two of the passes it can hold are the wide lanes, 98 and 99 - a batch is `allow`
        // candidates drawn from the set, and both wide ones can be in it - so the wave is
        // `allow - 2` pair lanes plus two wide ones. At 4 GiB and a 64 MiB block that is
        // **four passes where five fit before 99 existed**: the second 1 GiB table is what
        // the wider line costs, and it is paid here, in the plan, rather than in a byte.
        // (Every candidate still runs and is still compared by length, so no archive
        // changes size because of this number - `run_wave` only bounds how many tables are
        // live at once.)
        //
        // Method 100 is a **third** 2^28 id, so the wave is `allow - 3` pair lanes plus
        // three wide ones and the plan loses one more pass: **three where four fit before
        // 100 existed**. Same reasoning, same place: the third 1 GiB table is paid in the
        // plan and not in a byte, and no archive moves because of it.
        assert_eq!(
            ul.cm_tables, 3,
            "4 GiB holds three ultra passes at a 64 MiB block"
        );
        assert_eq!(ul.per_block, BLOCK_FIXED_BYTES + (192 << 20) + 3 * ul_wide);
        assert_eq!(
            ul.per_block - (BLOCK_FIXED_BYTES + (192 << 20) + 3 * ul_pair),
            3 * (ul_wide - ul_pair),
            "the wave is dearer than three narrow passes by exactly three table widths"
        );
        assert!(
            BLOCK_FIXED_BYTES + (192 << 20) + ul_pair + 3 * ul_wide > budget,
            "four passes of the three-wide-lane plan do not fit, which is why it lost one"
        );
    }

    /// The an earlier sweep utilisation audit's three pins (the earlier notes sections 2
    /// and 5): a profile is charged for the passes it *runs*, and a machine-sized pool
    /// budget has to reach the thread count on every ratio lane.
    ///
    /// None of this can move an archive byte, which is why it is asserted as arithmetic and
    /// not measured as bytes: `cm_tables` reaches only `run_wave`'s batch width, and
    /// `run_wave` returns the candidates in the order it was given them, so the same
    /// payloads are compared in the same order at any `allow`. The window decides when a
    /// block is encoded, never which block or which winner. the earlier notes section 8b
    /// is the measurement: the same charge, byte-identical on all nine pool corpora.
    #[test]
    fn the_pool_budget_reaches_every_lane_that_can_use_it() {
        // (a) One pass, one table. `mid` at the shipped effort - effort 1 is the default
        // (`mid_effort_hook`), and at effort 1 `run_alt` is false, so `jobs.len() == 1`.
        assert_eq!(
            cm_candidate_count(Profile::Mid),
            1,
            "mid runs one pass at the shipped effort, so it holds one table"
        );
        assert_eq!(cm_candidate_count(Profile::MidFast), 1);
        assert_eq!(
            cm_candidate_count(Profile::Max),
            2,
            "max really runs two pair lanes, and is still charged two"
        );

        // (b) 16 GiB - the adaptive ceiling - must be enough for `max` on `max`'s own 27 MiB
        // geometry. Two facts, both of them the audit's: the charge holds **16** blocks of
        // 966 MiB in 16 GiB (the figure that was 4 blocks, and 8 threads, at the shipped
        // 4 GiB), and the planner then picks the *smallest* window that reaches the pool -
        // the loop updates only on a strict improvement - which is 12 blocks of two passes.
        // Asserting `window >= 16` here would ask the planner to hold 16 blocks x 2 passes
        // = 32 passes that 24 threads cannot use, which is more memory for no more
        // concurrency, so the pin is the block count the charge fits and the passes it
        // actually puts in flight.
        let wide = 16u64 << 30;
        let mx = plan_pool(Profile::Max, 27 << 20, 24, wide);
        assert!(
            16 * mx.per_block <= wide,
            "16 GiB holds {} max blocks of {} MiB, wanted at least 16",
            wide / mx.per_block,
            mx.per_block >> 20
        );
        assert!(
            mx.window >= 12,
            "16 GiB should fill the pool inside 12 max blocks, it planned {}",
            mx.window
        );

        // (c) Every ratio lane's *real* concurrency - `window` blocks, each running
        // `cm_candidate_count` passes, capped by the thread count - reaches the full pool
        // at 16 GiB. This is the number the auditor predicted from the source and the last
        // one that was wrong: `mid` reached 7 of 24 on the shipped charge.
        for (profile, block) in [
            (Profile::Max, 27usize << 20),
            (Profile::Mid, 8 << 20),
            (Profile::MidFast, 8 << 20),
        ] {
            let plan = plan_pool(profile, block, 24, wide);
            let runs = cm_candidate_count(profile);
            assert_eq!(
                (plan.window * runs).min(24),
                24,
                "{profile:?} reaches {} x {runs} = {} of 24 threads at 16 GiB",
                plan.window,
                plan.window * runs
            );
            assert!(
                plan.cm_tables <= runs,
                "{profile:?} charges {} passes for {runs} that run",
                plan.cm_tables
            );
        }
    }

    /// Methods 91, 92, 94 and 96 hold the *same* `t_long` at two different widths, and
    /// exactly one of them runs on a block. The plan has to charge that table once and at
    /// the wider width - not once per id (24 MiB for a block that allocates 16) and not the
    /// narrow one (which would under-state the widest candidate the ladder can win with).
    ///
    /// This is the assertion that would have caught the rebase's own bug: 93 was priced on
    /// its own branch as `LONG_TABLE_BYTES + LONG_TABLE_BYTES_FINE`, which is the sum, and
    /// the sum is memory no block ever holds.
    ///
    /// It is also the assertion that prices the three wide lanes, 98, 99 and 100: their
    /// counter table is one bit wider than every other candidate's, so the wave charges at
    /// most three 2^28 pair lanes and `allow - 3` 2^27 ones - not `allow` pairs of the
    /// narrow size (which would under-state the wave by 512 MiB per wide lane), not `allow`
    /// wide ones (which no batch can hold, since only three candidates are wide), and not
    /// two wide lanes, which was right while 98 and 99 were the only ids that could declare
    /// a 2^28 table and under-states a batch of `{98, 99, 100}` by exactly one table.
    ///
    /// An earlier sweep adds method 101, and this is the assertion that prices it: **one more
    /// narrow pair lane** and nothing else. 101 declares 2^27 like its parent and allocates
    /// no table of its own, so the wave goes 22 -> 23 narrow lanes and the wide-lane charge
    /// does not move. The plan itself does not move either, which is the point: `wave_cost`
    /// prices a batch by `allow`, not by the size of the set, so 28 candidates in batches of
    /// three and 29 in batches of three are the same memory - what the extra candidate
    /// costs is one more full CM pass per block per geometry and one more batch
    /// (`ceil(29 / 3) = 10` against `ceil(28 / 3) = 10`, also the same).
    #[test]
    fn the_pool_charges_the_shared_long_table_once_at_the_finer_width() {
        let block = 1usize << 20;
        let bits = cm_mem_bits(Profile::Ultra, block);
        let pair = cm::candidate_bytes(bits, false, true);
        let single = cm::candidate_bytes(bits, false, false);
        let wide = cm::candidate_bytes(bits + 1, false, true);
        assert_eq!(
            cm_candidate_count(Profile::Ultra),
            29,
            "ultra's candidate set"
        );
        // Twenty-three narrow pair lanes (97 among them: it holds the pair slot and shares
        // `t_long` with 91/92/94, which is why that table is charged once at 16 MiB; 101
        // is a twenty-third, with no table of its own), plus the three 2^28 lanes as their
        // own charge, plus three plain ones.
        assert_eq!(
            cm_wave_bytes(Profile::Ultra, block),
            23 * pair + 3 * wide + 3 * single + cm::LONG_TABLE_BYTES_FINE,
            "twenty-three pair lanes, the three 2^28 lanes, three plain ones, and the long table once at 16 MiB"
        );
        assert_eq!(
            cm_wave_bytes(Profile::Ultra, block)
                - (22 * pair + 3 * wide + 3 * single + cm::LONG_TABLE_BYTES_FINE),
            pair,
            "101 costs exactly one narrow pair lane and no table"
        );
        assert_eq!(
            cm::LONG_TABLE_BYTES_FINE,
            2 * cm::LONG_TABLE_BYTES,
            "the finer slot is twice the two-byte one, so the charge is 8 -> 16 and not 8 + 16"
        );
        // ... and the charge is not the sum of the long lanes' tables, which is what
        // `LONG_TABLE_BYTES + LONG_TABLE_BYTES_FINE` would have cost.
        assert!(
            cm_wave_bytes(Profile::Ultra, block)
                < 23 * pair
                    + 3 * wide
                    + 3 * single
                    + cm::LONG_TABLE_BYTES
                    + cm::LONG_TABLE_BYTES_FINE,
            "the shared table is charged at its width, not once per id that holds it"
        );
        // A wave of `allow` passes holds all three wide lanes as soon as it holds three
        // passes: `allow - 3` pairs plus the three 2^28 ones. Both ends of the mistake are
        // excluded by its own arithmetic, and so is the two-wide-lane charge `{98, 99}`
        // alone used to have.
        assert_eq!(
            wave_cost(Profile::Ultra, block, 4),
            pair + 3 * wide,
            "one narrow lane and the three wide ones"
        );
        assert_eq!(
            wave_cost(Profile::Ultra, block, 3),
            3 * wide,
            "a batch of three can be 98, 99 and 100: the widest plan this set can hold"
        );
        assert_eq!(
            wave_cost(Profile::Ultra, block, 2),
            2 * wide,
            "two passes: two of the three wide lanes"
        );
        assert_eq!(
            wave_cost(Profile::Ultra, block, 1),
            wide,
            "a batch of one runs one candidate, so it holds one table"
        );
        assert!(wave_cost(Profile::Ultra, block, 4) > 4 * pair);
        assert!(wave_cost(Profile::Ultra, block, 4) < 4 * wide);
        // And the wide lanes are the ones `cm::declared_memory` prices for a 98/99/100
        // payload: the pool's charge and the reader's budget are the same function of the
        // same params, asserted in `cm::tests::the_2p28_lane_is_the_one_the_reader_prices`,
        // `cm::tests::method_99_is_the_2p28_lane_at_97s_switches` and
        // `cm::tests::method_100_is_the_2p28_lane_with_the_schedule`.
    }

    /// The writer's charge for the PAQ lane has to be the memory the lane allocates, and
    /// it has to be paid on exactly the blocks the lane starts on. Both halves were wrong:
    /// the figure omitted the 32 MiB block-tag array, and the gate was `prose_like`, which
    /// is narrower than `pq_candidate` - so `ultra` on binaries and media held a gigabyte
    /// the pool was never told about, and `max`'s trial held it for free.
    #[test]
    fn pq_charge_is_the_allocation_and_follows_the_lane_that_runs() {
        let below = vec![b'x'; (4 << 20) - 1];
        assert_eq!(pq_block_memory(Profile::Ultra, &below), 0);
        assert_eq!(pq_block_memory(Profile::Max, &below), 0);

        // Not prose, but `ultra` runs the lane on every block this big.
        let binary: Vec<u8> = (0..(8usize << 20))
            .map(|i| (i.wrapping_mul(37) % 251) as u8)
            .collect();
        assert!(!prose_like(&binary));
        let charged = pq_block_memory(Profile::Ultra, &binary);
        assert_eq!(
            charged,
            crate::pq::declared_bytes(PQ_MEM_BITS, binary.len() as u64)
        );
        // The same figure the *reader* divides its budget by for such a payload, which is
        // what ties the writer's charge to the decoder's promise: both call
        // `pq::declared_bytes`, the writer with this block's length and the reader with
        // the `raw_len` the payload carries.
        let mut payload = vec![50u8, PQ_MEM_BITS as u8];
        crate::varint::write_varint(&mut payload, binary.len() as u64);
        assert_eq!(charged, crate::pq::declared_memory(&payload));
        // 1 GiB of counters plus the tag and match arrays: a gigabyte is not optional.
        assert!(
            charged >= (1 << 30) && charged <= (1100u64 << 20),
            "charged {charged}"
        );

        let mut prose = b"the quick brown fox jumps over the lazy dog
"
        .repeat(200_000);
        prose.truncate(8 << 20);
        assert!(line_dense_sample(&prose));
        // `max`'s trial carries two sample encodes on the *filtered* block, which the
        // writer cannot repeat without doubling them, so it stays unpriced here - the
        // comment on `pq_block_memory` says why charging the cheap gate instead would be
        // worse (a 6x smaller window on every line-dense corpus). Asserted so that a
        // later change to this has to be deliberate.
        for profile in [Profile::Fast, Profile::Balanced, Profile::Mid, Profile::Max] {
            assert_eq!(pq_block_memory(profile, &prose), 0, "{profile:?}");
            assert_eq!(pq_block_memory(profile, &binary), 0, "{profile:?}");
        }
    }

    #[test]
    fn prose_gate_separates_text_from_records() {
        let prose = b"the quick brown fox jumps over the lazy dog, and then some. ".repeat(2000);
        assert!(prose_like(&prose));
        // The same text with a third of it replaced by digits is not prose any more:
        // this is what keeps logs, json and csv on the CM lane.
        let mut numbers = prose.clone();
        for i in (0..numbers.len()).step_by(3) {
            numbers[i] = b'7';
        }
        assert!(!prose_like(&numbers));
        assert!(!prose_like(b""));
        assert!(!prose_like(&vec![0u8; 1 << 16]));
    }

    /// The pre-gate in front of the pq trial: short lines pass, prose paragraphs and
    /// binary records do not. Without this gate the trial alone measured 7-10 % more
    /// pack at `max` on enwik8, json and binaries for no archive change.
    #[test]
    fn line_dense_gate_reads_line_length() {
        let mut code = Vec::new();
        while code.len() < (5 << 20) {
            code.extend_from_slice(b"    let total = counts.iter().sum();\n");
        }
        assert!(line_dense_sample(&code));
        let prose = b"the quick brown fox jumps over the lazy dog and keeps running on and on. \n"
            .repeat(50000);
        assert!(!line_dense_sample(&prose));
        let mut binary = vec![0u8; 5 << 20];
        for (i, b) in binary.iter_mut().enumerate() {
            *b = (i * 37 % 251) as u8;
        }
        assert!(!line_dense_sample(&binary));
        assert!(!line_dense_sample(b"short\nlines\n"));
    }

    /// The PAQ lane's own round-trips live in `pq::tests`; what this covers is the
    /// container's dispatch and the length check around it, which is the part the
    /// archive reader depends on.
    #[test]
    fn pq_payload_dispatches() {
        let data = b"the quick brown fox jumps over the lazy dog. ".repeat(400);
        let enc = pq::encode_block(&data, 16);
        assert_eq!(enc[0], 50, "payload must name its method");
        let mut out = Vec::new();
        decode(CODEC_PQ, FILTER_NONE, &enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data);

        // A payload whose declared length disagrees must fail without leaving bytes.
        let mut bad = Vec::new();
        assert!(decode(CODEC_PQ, FILTER_NONE, &enc, &mut bad, data.len() + 1).is_err());
        assert!(bad.is_empty());
    }

    /// The BCJ arm of `decode`'s filter dispatch. It was reachable only through a
    /// catch-all that this crate's own strictness change removed, which silently made
    /// every BCJ-filtered block undecodable - a whole-archive failure that no test
    /// covered, because no corpus in the suite produced one.
    #[test]
    fn bcj_filter_inverts_on_decode() {
        // Bytes with the call/jump density the chooser looks for, and compressible.
        let mut data: Vec<u8> = Vec::with_capacity(1 << 16);
        let mut x: u32 = 0x1234_5678;
        while data.len() < (1 << 16) {
            for _ in 0..8 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let v = (x >> 8) as u32 & 0x1f;
                data.push(0xE8);
                data.extend_from_slice(&(v * 0x0101_0101 + 0x0101).to_le_bytes());
                data.push(0x90);
            }
        }
        let mut filtered = data.clone();
        filters::x86_bcj(&mut filtered, false);
        let payload = fast::encode_block(&filtered, &fast::FastParams::fast());
        let mut out = Vec::new();
        decode(CODEC_FAST, FILTER_BCJ, &payload, &mut out, data.len()).unwrap();
        assert_eq!(out, data, "BCJ inverse must reproduce the block");
    }

    /// Filter 9 (`BCJ2`) through the container: `check_filter` accepts it, the codec's
    /// output length is `raw_len` like filter 1, and `decode` inverts both passes in the
    /// reverse order. The block is x86-64 shaped - calls *and* RIP-relative loads - so the
    /// second pass has something to convert and the test is not passing on an identity.
    #[test]
    fn filter_nine_round_trips() {
        let mut data: Vec<u8> = Vec::with_capacity(1 << 15);
        let mut x: u32 = 0x9E37_79B9;
        while data.len() < (1 << 15) {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            // lea rax, [rip + d] / mov rax, [rip + d]: the shape class 3 exists for.
            data.extend_from_slice(&[0x48, 0x8D, 0x05]);
            data.extend_from_slice(&(x & 0x0003_FFFF).to_le_bytes());
            data.push(0xE8);
            data.extend_from_slice(&(x >> 8).to_le_bytes());
            data.push(0x90);
        }
        let filtered = bcj2_transform(&data).expect("BCJ2 must apply to code-shaped bytes");
        assert_ne!(filtered, data, "the transform must change the block");
        let payload = fast::encode_block(&filtered, &fast::FastParams::fast());
        let mut out = Vec::new();
        decode(CODEC_FAST, FILTER_BCJ2, &payload, &mut out, data.len()).unwrap();
        assert_eq!(out, data, "filter 9's inverse must reproduce the block");

        // An id above FILTER_MAX is corruption and leaves nothing behind - the rule
        // a regression test pins end to end at the index. `FILTER_MAX` is filter 12
        // since 1.13, so the smallest id the gate must refuse is 13.
        let mut out = Vec::new();
        let err = decode(CODEC_FAST, FILTER_MAX + 1, &payload, &mut out, data.len());
        assert!(err.is_err(), "filter {} must not decode", FILTER_MAX + 1);
        assert!(
            out.is_empty(),
            "filter {} left bytes behind",
            FILTER_MAX + 1
        );

        // And `apply_filter` refuses a block whose inverse does not reproduce it: that is
        // what keeps a bad transform from ever reaching an archive.
        assert!(apply_filter(FILTER_BCJ2, b"short").is_none());
    }

    /// Filter 12 through the real encode/decode pair, including the transformed length in
    /// front of the payload - the one structural difference the id adds.
    ///
    /// The first end-to-end build of this id wrote the *payload's* length there instead of
    /// the transformed one, and the unit test agreed with it because it built the prefix
    /// itself. This one is framed by the encoder's own helper, so the bytes under test are
    /// the bytes it writes (`the measurement log` §140.6).
    #[test]
    fn the_text_filter_round_trips() {
        let mut data = Vec::with_capacity(1 << 16);
        let mut x: u32 = 0x1234_5678;
        while data.len() < (1 << 16) {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.extend_from_slice(
                format!(
                    "The section {x} of the treaty was read again and again, in 1789 and 1914,                      over the same words. "
                )
                .as_bytes(),
            );
        }
        let transformed = text_transform(&data).expect("prose must take the text transform");
        assert_ne!(transformed, data, "the transform must change the block");
        let payload = fast::encode_block(&transformed, &fast::FastParams::fast());
        let framed = frame_transformed_payload(payload.clone(), transformed.len());
        // What the reader does: strip the declaration, hand its value to the codec.
        let mut skip = 0usize;
        let declared = crate::varint::read_varint(&framed, &mut skip).unwrap() as usize;
        assert_eq!(
            declared,
            transformed.len(),
            "the prefix is the transformed length"
        );
        let mut out = Vec::new();
        decode_with_dict(
            CODEC_FAST,
            FILTER_TEXT,
            &framed[skip..],
            &mut out,
            data.len(),
            Some(declared),
            None,
        )
        .unwrap();
        assert_eq!(out, data, "filter 12's inverse must reproduce the block");

        // The declaration is not optional: a text payload without one would be asked of the
        // codec at the block's own length, so the filter refuses it outright.
        let mut out = Vec::new();
        let err = decode_with_dict(
            CODEC_FAST,
            FILTER_TEXT,
            &framed[skip..],
            &mut out,
            data.len(),
            None,
            None,
        );
        assert!(
            err.is_err(),
            "a text payload with no declared length must be refused"
        );

        // A payload whose declared transformed length is longer than the block is damage, and
        // it must be refused before the codec is entered - never decoded into a longer block.
        let mut out = Vec::new();
        let err = decode_with_dict(
            CODEC_FAST,
            FILTER_TEXT,
            &payload,
            &mut out,
            data.len(),
            Some(data.len() + 1),
            None,
        );
        assert!(
            err.is_err(),
            "a transform longer than the block must be refused"
        );
        assert!(out.is_empty(), "a refused transform left bytes behind");

        // A truncated dictionary is corruption, not a panic and not a short block.
        let short = [0x01u8, 0x01, 0x01, 0x01];
        let mut out = Vec::new();
        let err = decode_with_dict(
            CODEC_FAST,
            FILTER_TEXT,
            &short,
            &mut out,
            data.len(),
            Some(2),
            None,
        );
        assert!(err.is_err(), "a malformed text stream must be refused");
        assert!(out.is_empty(), "a malformed text stream left bytes behind");
    }

    /// The `ultra` filter vote is **exact**: every form a block filter could ship in is
    /// coded by the whole ladder, and the smallest *payload* wins - not the smallest price on
    /// one lane, which is what the vote used to compare and what let `silesia` grow 4,347 B
    /// (the earlier notes).
    ///
    /// The instrument is `encode_best_form`, the one function both vote sites go through, so
    /// this pins the machinery on forms whose answers a test can check by hand rather than on
    /// a sniffed BCJ pair (whose gain gate needs real executable bytes). The forms here are
    /// deliberately not transforms of each other: the point is which *payload* is kept, and
    /// three inputs of very different compressibility make that unambiguous.
    #[test]
    fn the_filter_vote_codes_every_form_and_ships_the_smallest_payload() {
        // Prose compresses, noise does not, and a copy of the prose ties the first form.
        let mut prose = Vec::with_capacity(120 << 10);
        let mut x: u32 = 0x1357_9BDF;
        while prose.len() < (120 << 10) {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            prose.extend_from_slice(
                format!("the treaty was read again in 1789 and 1914, article {x}. ").as_bytes(),
            );
        }
        let mut noise = Vec::with_capacity(prose.len());
        let mut y: u64 = 0x9E37_79B1_85EB_CA87;
        while noise.len() < prose.len() {
            y ^= y << 13;
            y ^= y >> 7;
            y ^= y << 17;
            noise.extend_from_slice(&y.to_le_bytes());
        }
        let knobs = Knobs {
            level: Some(1),
            ..Knobs::default()
        };
        let best = encode_best_form(
            &prose,
            Profile::Ultra,
            None,
            WordMode::Auto,
            knobs,
            vec![
                VotedForm {
                    filter: FILTER_NONE,
                    bytes: noise.clone(),
                },
                VotedForm {
                    filter: FILTER_NONE,
                    bytes: prose.clone(),
                },
            ],
        );
        let prose_only = encode_form(
            &prose,
            Profile::Ultra,
            None,
            WordMode::Auto,
            knobs,
            Some(VotedForm {
                filter: FILTER_NONE,
                bytes: prose.clone(),
            }),
        );
        assert_eq!(
            best.payload.len(),
            prose_only.payload.len(),
            "the vote must keep the form whose *payload* is smallest, not the first one offered"
        );
        assert!(
            best.payload.len() < noise.len() / 2,
            "and it must be the prose payload, not the noise"
        );

        // A tie keeps the incumbent: same bytes in, the same form out, so a block where the
        // extra forms gain nothing writes exactly the archive it wrote before.
        let tied = encode_best_form(
            &prose,
            Profile::Ultra,
            None,
            WordMode::Auto,
            knobs,
            vec![
                VotedForm {
                    filter: FILTER_NONE,
                    bytes: prose.clone(),
                },
                VotedForm {
                    filter: FILTER_NONE,
                    bytes: prose.clone(),
                },
            ],
        );
        assert_eq!(
            tied.payload, prose_only.payload,
            "a tie must not move a byte"
        );
    }

    /// `the format definition` §5.2: a filter the reader cannot invert is corruption, never "no
    /// filter". Before this the id fell through to the BCJ-inverse helper and the
    /// block decoded as raw bytes with a valid checksum.
    #[test]
    fn unknown_filter_is_corruption() {
        let data = b"the quick brown fox jumps over the lazy dog
"
        .repeat(200);
        let payload = fast::encode_block(&data, &fast::FastParams::fast());
        // Nothing shipped writes ids 3, 4 or 5: the delta pair lost its measurement
        // and `UP` needs a stride the block header has no field for. A reader must
        // refuse all of them rather than decode them as raw bytes.
        for bad in [3u8, 4, 5, 8, 200] {
            let mut out = Vec::new();
            let err = decode(CODEC_FAST, bad, &payload, &mut out, data.len());
            assert!(err.is_err(), "filter id {bad} decoded as identity");
            assert!(out.is_empty(), "filter id {bad} left bytes behind");
        }
    }

    /// A block that is a uniform table carries filter id 7 from `fast`/`balanced` on,
    /// and the inverse has to reproduce it byte for byte. The shape is the benchmark
    /// export's: an id, a categorical field that repeats, a small numeric field.
    #[test]
    fn column_filter_fires_on_a_table() {
        let nl = '\n';
        let mut text = String::from("id,name,value,flag");
        text.push(nl);
        for i in 0..4000u32 {
            text.push_str(&format!(
                "{},{},{}.{:02},{}",
                i,
                ["alpha", "beta", "gamma", "delta"][(i % 4) as usize],
                i % 97,
                (i * 7919) % 100,
                if i % 3 == 0 { "yes" } else { "no" }
            ));
            text.push(nl);
        }
        let data = text.into_bytes();
        for profile in [Profile::Fast, Profile::Balanced] {
            let enc = encode(&data, profile);
            assert_eq!(
                enc.filter, FILTER_COLUMN,
                "table block was not transposed at {profile:?}"
            );
            let mut out = Vec::new();
            decode(
                enc.codec,
                enc.filter,
                enc.stored_bytes(&data),
                &mut out,
                data.len(),
            )
            .unwrap();
            assert_eq!(out, data, "column inverse must reproduce the block");
        }
        // A table is not prose: no stable comma count, so the sniff never offers the
        // transform and `max` keeps the block on its own lane.
        let prose = "the quick brown fox, jumps over the lazy dog."
            .repeat(400)
            .into_bytes();
        assert!(!tabular_sniff(&prose));
        assert!(!tabular_sniff(b""));
        assert!(!tabular_sniff(&[b'\n'; 8192]));
    }

    /// A table with a zero-padded monotone counter, which is the shape id 8 exists for.
    fn counter_table(rows: usize) -> Vec<u8> {
        let mut s = String::from("seq,a,b,c\n");
        for i in 0..rows {
            s.push_str(&format!(
                "{:06},{},{},{}\n",
                i,
                ["a", "b"][i % 2],
                ["x", "y"][(i / 2) % 2],
                ["p", "q", "r"][i % 3]
            ));
        }
        s.into_bytes()
    }

    /// The same shape with no column that can carry a delta: every field is a word, and
    /// the first column's words are not even one width.
    fn word_table(rows: usize) -> Vec<u8> {
        let mut s = String::from("name,a,b\n");
        for i in 0..rows {
            s.push_str(&format!(
                "word{},{},{}\n",
                i,
                ["red", "green", "blue"][i % 3],
                ["up", "down"][i % 2]
            ));
        }
        s.into_bytes()
    }

    /// Filter 8 is chosen over 7 exactly when the delta wins on the bytes that differ.
    #[test]
    fn column_delta_is_chosen_over_the_plain_transpose_when_it_pays() {
        let table = counter_table(2000);
        assert_eq!(
            column_delta_mask(&table),
            1,
            "only the monotone counter column"
        );
        assert!(
            filters::column_delta_encode(&table, column_delta_mask(&table)).is_some(),
            "the counter column is one width"
        );
        let fp = fast::FastParams::fast();
        let (id, body, coded) = column_choice(&table, &fp).expect("a table");
        assert_eq!(id, FILTER_COLUMN_DELTA);
        assert!(
            coded.len() < fast::encode_block(&table, &fp).len(),
            "the shipped form must be smaller than the raw block"
        );
        assert_eq!(body.len(), table.len() + filters::COLUMN_DELTA_HEADER);
        // And the block API records it, at both LZ profiles, and inverts it.
        for profile in [Profile::Fast, Profile::Balanced] {
            let enc = encode(&table, profile);
            assert_eq!(enc.filter, FILTER_COLUMN_DELTA, "at {profile:?}");
            let mut out = Vec::new();
            decode(
                enc.codec,
                enc.filter,
                enc.stored_bytes(&table),
                &mut out,
                table.len(),
            )
            .unwrap();
            assert_eq!(
                out, table,
                "the delta inverse must reproduce the block at {profile:?}"
            );
        }
    }

    /// No delta-able column means no id 8: the transform could only add eight dead bytes,
    /// so the chooser keeps id 7 and the block is exactly what CAT writes today.
    #[test]
    fn a_table_with_no_digit_column_keeps_the_plain_column_filter() {
        let table = word_table(2000);
        assert_eq!(column_delta_mask(&table), 0, "no column is monotone digits");
        assert!(filters::column_delta_encode(&table, 0).is_none());
        let fp = fast::FastParams::fast();
        let (id, body, coded) = column_choice(&table, &fp).expect("a table");
        assert_eq!(id, FILTER_COLUMN);
        assert!(coded.len() < fast::encode_block(&table, &fp).len());
        assert_eq!(body.len(), table.len() + filters::COLUMN_HEADER);
        let enc = encode(&table, Profile::Fast);
        assert_eq!(enc.filter, FILTER_COLUMN);
        let mut out = Vec::new();
        decode(
            enc.codec,
            enc.filter,
            enc.stored_bytes(&table),
            &mut out,
            table.len(),
        )
        .unwrap();
        assert_eq!(out, table);
    }

    /// A timestamp/counter series: every value is a distinct eight-digit number at fixed
    /// digit positions (so one width and one layout per column) and the step is constant
    /// after the prefix the mask is decided on. This is the shape id 8 exists for.
    fn tick_table(rows: u32) -> Vec<u8> {
        let mut s = String::new();
        for r in 0..rows {
            let v = if r < 6000 {
                10_000_000 + r
            } else {
                10_000_000 + r.wrapping_mul(9_999) % 89_999_999
            };
            s.push_str(&format!(
                "{:04}-{:02}-{:02},x\n",
                v / 10_000,
                (v / 100) % 100,
                v % 100
            ));
        }
        s.into_bytes()
    }

    /// Id 8 must be priced on its own, never gated on id 7 having won.
    ///
    /// The block below is a tick series whose digit columns are scattered, so the
    /// transpose *alone* loses to the raw block (120,850 B against 78,182 B for the block
    /// as recorded) while the delta over the same table is a constant step (2,121 B).
    /// `column_choice` used to return `None` on the first comparison and the block was
    /// written unfiltered, at 47x the size the filter it never looked at would have
    /// reached.
    ///
    /// The second assertion is the rule from the other side: an id 8 the chooser records
    /// must be *strictly* smaller than the plain form it displaces, because its payload is
    /// the same bytes plus the eight-byte column mask.
    #[test]
    fn a_table_whose_transpose_loses_is_still_delta_coded() {
        let data = tick_table(40_000);
        let fp = fast::FastParams::fast();
        let plain = filters::column_encode(&data).expect("a table");
        let mask = column_delta_mask(&data);
        assert_eq!(
            mask, 1,
            "the tick column is monotone digits, the `x` column is not digits"
        );
        let raw_n = fast::encode_block(&data, &fp).len();
        let plain_n = fast::encode_block(&plain, &fp).len();
        assert!(
            plain_n * 100 >= raw_n * 98,
            "the plain transpose must lose this block (plain {plain_n}, raw {raw_n}) or the test proves nothing"
        );
        let (id, body, _coded) = column_choice(&data, &fp).expect("the delta pays on its own");
        assert_eq!(id, FILTER_COLUMN_DELTA);
        assert!(
            fast::encode_block(&body, &fp).len() < plain_n,
            "id 8 may not be recorded when it loses to id 7"
        );
        for profile in [Profile::Fast, Profile::Balanced] {
            let enc = encode(&data, profile);
            assert_eq!(enc.filter, FILTER_COLUMN_DELTA, "at {profile:?}");
            assert!(
                enc.payload.len() * 20 < data.len(),
                "at {profile:?} the block is {} B for {} B of input: the delta did not pay",
                enc.payload.len(),
                data.len()
            );
            let mut out = Vec::new();
            decode(
                enc.codec,
                enc.filter,
                enc.stored_bytes(&data),
                &mut out,
                data.len(),
            )
            .unwrap();
            assert_eq!(
                out, data,
                "the delta inverse must reproduce the block at {profile:?}"
            );
        }
    }

    /// A block that does not clear id 7's 2 % gate is recorded as unfiltered, never as a
    /// column id whose inverse nobody applied (`the report` §10 item 9).
    #[test]
    fn a_table_that_does_not_pay_is_recorded_unfiltered() {
        // Uniform commas, so the sniff fires, but the fields are high-entropy in every
        // column: transposing cannot help, and the delta has no column to work on.
        let mut x = 0x9e3779b97f4a7c15u64;
        let mut s = String::from(
            "a,b,c
",
        );
        for _ in 0..4000 {
            for k in 0..3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if k > 0 {
                    s.push(',');
                }
                for _ in 0..6 {
                    s.push((b'!' + (x % 90) as u8) as char);
                    x = x.rotate_left(11) ^ 0x2545f491;
                }
            }
            s.push('\n');
        }
        let data = s.into_bytes();
        let enc = encode(&data, Profile::Fast);
        assert!(
            enc.filter != FILTER_COLUMN_DELTA,
            "a rejected filter must never be recorded"
        );
        // Nothing pays on this block, so it is stored: `codec 0` keeps no filter id at all,
        // which is the strongest form of "a losing filter is never recorded". The payload
        // is empty by contract (`Encoded::stored`), so the block must be read back through
        // `stored_bytes` - the same path the writer uses.
        assert_eq!(enc.codec, CODEC_STORE, "an incompressible table is stored");
        assert_eq!(enc.filter, FILTER_NONE);
        let mut out = Vec::new();
        decode(
            enc.codec,
            enc.filter,
            enc.stored_bytes(&data),
            &mut out,
            data.len(),
        )
        .unwrap();
        assert_eq!(out, data);
    }

    /// The CM trial's executable arm follows the *detector*, not the BCJ gain gate.
    ///
    /// The two disagree on real images: `the report` §10 item 5 records that two
    /// of eight binary blocks fail the 256 KiB BCJ sample gate. Keying the trial on
    /// `filter == FILTER_BCJ` therefore demoted those blocks to LZ - one proxy
    /// measured with the fast lane, deciding whether a 0.3 MB/s CM pass may run on
    /// machine code that pays 11.6 % for it.
    ///
    /// The block below is machine code by call density and the BCJ transform is a
    /// literal no-op on it (every operand's top byte is 0x01, so `test_ms_byte`
    /// refuses to convert and the filtered form is byte-identical), which is exactly
    /// the disagreement: detector yes, gain gate no.
    #[test]
    fn the_cm_trial_follows_the_executable_detector_not_the_bcj_gate() {
        let mut data = vec![0x01u8; 5 << 20]; // over the 4 MiB `max` cap, not printable
        for i in 0..data.len() / 50 {
            data[i * 50] = 0xE8; // call: 20 per mille
        }
        assert!(
            filters::call_density_per_mille(&data[..64 << 10]) >= 12,
            "the block must read as code"
        );
        assert!(looks_executable(&data));
        assert_eq!(
            choose_filter(&data),
            FILTER_BCJ,
            "the chooser still asks for BCJ"
        );
        assert!(
            apply_filter(FILTER_BCJ, &data).is_none(),
            "and the gain gate must refuse it, or this test proves nothing"
        );
        // The old rule refused the trial here. The content judgement admits it at the
        // ratio profiles, and nowhere else: `mid`'s charter is speed, `fast`/`balanced`
        // have no CM ladder.
        assert!(cm_trial_admitted(&data, Profile::Max));
        assert!(cm_trial_admitted(&data, Profile::Ultra));
        assert!(!cm_trial_admitted(&data, Profile::Mid));
        assert!(!cm_trial_admitted(&data, Profile::Balanced));
        assert!(!cm_trial_admitted(&data, Profile::Fast));
        // A text block still gets in through `cm_candidate`, and a small block through
        // the cap - the other two arms are unchanged.
        assert!(cm_trial_admitted(&vec![b'a'; 8 << 10], Profile::Mid));
        assert!(cm_trial_admitted(&vec![0x01u8; 64 << 10], Profile::Mid));
    }

    #[test]
    fn the_second_mixer_layer_rides_only_the_lanes_each_profile_pays_for() {
        // The state-pair half is worse on prose (+0.19 % tree, +0.16 % enwik8, the note
        // beside the method), and `mid`'s second candidate *is* that lane on every block
        // that is not line-structured: substituting it there measured `mid` -0.17 % enwik8
        // and -0.35 % silesia in the central A/B. The line half is a mixer swap inside the
        // pass `mid` already runs and carries `mid`'s json win (-443 B, -0.119 %, quick
        // tier), so it stays. One boolean for both lanes is what this test exists to stop.
        assert_eq!(layered_lanes(Profile::Ultra), (true, true));
        assert_eq!(layered_lanes(Profile::Max), (true, true));
        assert_eq!(layered_lanes(Profile::Mid), (false, true));
        assert_eq!(layered_lanes(Profile::Balanced), (false, false));
        assert_eq!(layered_lanes(Profile::Fast), (false, false));
    }

    #[test]
    fn tmp_col_lens() {
        let nl = '\n';
        let mut text = String::from("id,name,value,flag");
        text.push(nl);
        for i in 0..4000u32 {
            text.push_str(&format!(
                "{},{},{}.{:02},{}",
                i,
                ["alpha", "beta", "gamma", "delta"][(i % 4) as usize],
                i % 97,
                (i * 7919) % 100,
                if i % 3 == 0 { "yes" } else { "no" }
            ));
            text.push(nl);
        }
        let data = text.into_bytes();
        let enc = filters::column_encode(&data).unwrap();
        let back = filters::column_decode(&enc).unwrap();
        println!(
            "raw {} enc {} back {} eq {}",
            data.len(),
            enc.len(),
            back.len(),
            back == data
        );
    }

    /// One incompressible chunk repeated `n` times: a block with a perfectly uniform byte
    /// histogram and an `n`:1 LZ match inside it.
    fn chunk_repeated(chunk_len: usize, n: usize) -> Vec<u8> {
        let mut x: u64 = 0x243f_6a88_85a3_08d3;
        let mut chunk = Vec::with_capacity(chunk_len);
        while chunk.len() < chunk_len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.extend_from_slice(&x.to_le_bytes());
        }
        chunk.truncate(chunk_len);
        chunk.repeat(n)
    }

    fn strided_entropy(data: &[u8]) -> u32 {
        entropy_q8(&sample(data, 1 << 16))
    }

    #[test]
    fn a_repeated_incompressible_chunk_is_not_stored() {
        // The brief's shape: one 256 KiB random chunk repeated 16 times. Measured facts
        // that decide where the fix has to live - strided entropy 7.946 bits, i.e. *under*
        // the 7.95 store probe, so the probe never fires on this block; 937 of 1000 probes
        // repeat. What stored it was the token lane's 64 KiB window, which cannot reach
        // 256 KiB back, and `fast` has no other lane.
        let data = chunk_repeated(256 << 10, 16);
        assert_eq!(data.len(), 4 << 20);
        assert!(
            strided_entropy(&data) < (7.95 * 256.0) as u32,
            "measured 7.946: the store probe already declines this fixture"
        );
        assert_eq!(
            duplicate_probe_pm(&data),
            937,
            "60 of 64 probes are repeats"
        );

        for profile in [Profile::Fast, Profile::Balanced, Profile::Max] {
            let enc = encode(&data, profile);
            let payload = enc.stored_bytes(&data);
            assert_ne!(
                enc.codec, CODEC_STORE,
                "profile {profile:?} stored a 16:1 block"
            );
            assert!(
                payload.len() * 4 < data.len(),
                "profile {profile:?} got only {} of {} bytes",
                payload.len(),
                data.len()
            );
            let mut out = Vec::new();
            decode(enc.codec, enc.filter, payload, &mut out, data.len()).unwrap();
            assert_eq!(out, data, "profile {profile:?}");
        }
    }

    #[test]
    fn the_store_probe_vetoes_a_block_that_repeats_itself() {
        // Where the *probe* is what stores the block: a chunk large enough that the
        // strided sample is still 7.99 bits, so before the veto `looks_incompressible`
        // said yes and the block was stored at 1.0000 with a 4:1 and an 8:1 match in it.
        for (chunk, n) in [(1 << 20, 4), (512 << 10, 8)] {
            let data = chunk_repeated(chunk, n);
            assert!(
                strided_entropy(&data) >= (7.95 * 256.0) as u32,
                "chunk {chunk} x {n}: the entropy half alone says store"
            );
            assert!(duplicate_probe_pm(&data) >= REPEAT_PM);
            assert!(
                !looks_incompressible(&data),
                "the veto must refuse the store"
            );
            let enc = encode(&data, Profile::Balanced);
            assert_ne!(enc.codec, CODEC_STORE, "chunk {chunk} x {n}");
            let payload = enc.stored_bytes(&data);
            // n:1 leaves the first copy as literals, so the payload is a shade over 1/n of
            // the block - 2:1 is what both cases clear with room, and it is the claim that
            // matters: the block is no longer stored at 1.0000.
            assert!(
                payload.len() * 2 < data.len(),
                "chunk {chunk} x {n} got {} of {}",
                payload.len(),
                data.len()
            );
            let mut out = Vec::new();
            decode(enc.codec, enc.filter, payload, &mut out, data.len()).unwrap();
            assert_eq!(out, data);
        }
    }

    #[test]
    fn the_repeat_probe_is_silent_on_data_that_does_not_repeat() {
        // The veto and the fallback must never fire on the real incompressible case, or
        // the store path is lost where it is the right answer: independent random bytes
        // are exactly what the `random` corpus is.
        let mut x: u64 = 0x1319_8a2e_0370_7344;
        let mut noise = Vec::with_capacity(4 << 20);
        while noise.len() < 4 << 20 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            noise.extend_from_slice(&x.to_le_bytes());
        }
        noise.truncate(4 << 20);
        assert_eq!(duplicate_probe_pm(&noise), 0);
        assert!(looks_incompressible(&noise));
        for profile in [Profile::Fast, Profile::Balanced, Profile::Max] {
            let enc = encode(&noise, profile);
            assert_eq!(enc.codec, CODEC_STORE, "profile {profile:?}");
            assert_eq!(enc.stored_bytes(&noise).len(), noise.len());
        }
    }

    #[test]
    fn a_stored_block_is_borrowed_not_copied() {
        // Everything the container writes for a stored block must be the caller's own
        // buffer, byte for byte, and the coded payload must stay empty - that empty
        // payload is the flag `stored_bytes` keys on, so a codec that ever set
        // CODEC_STORE with real bytes would silently write an empty block.
        // Uniform bytes, so the store probe fires and no lane can shrink the block: this
        // test is about the payload handover, not about the chooser.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut noise = Vec::with_capacity(300 << 10);
        while noise.len() < 300 << 10 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            noise.push(x as u8);
        }
        let enc = encode(&noise, Profile::Balanced);
        assert_eq!(enc.codec, CODEC_STORE);
        assert!(enc.payload.is_empty());
        assert_eq!(
            enc.stored_bytes(&noise).as_ptr(),
            noise.as_ptr(),
            "the block must be borrowed, not copied"
        );
        assert_eq!(enc.stored_bytes(&noise).len(), noise.len());
        assert_eq!(
            stored_digest(enc.stored_bytes(&noise)),
            stored_digest(&noise)
        );

        // A coded block still reports its own payload, and the container's length and
        // digest come from there - not from the raw block.
        let text = b"the quick brown fox jumps over the lazy dog, and again.
"
        .repeat(4096);
        let enc = encode(&text, Profile::Balanced);
        assert_ne!(enc.codec, CODEC_STORE);
        assert!(!enc.payload.is_empty());
        assert_eq!(enc.stored_bytes(&text).as_ptr(), enc.payload.as_ptr());
        assert!(enc.stored_bytes(&text).len() < text.len());
    }

    /// A deterministic 256 KiB of prose-shaped text, built here rather than borrowed.
    ///
    /// A pin on `include_str!`-ed source is a pin that changes whenever the file it
    /// quotes is edited - `parallel_candidates_still_encode_both` can afford that
    /// because it compares two payloads against each other, not against a constant.
    /// This fixture has to be independent of the tree, or the number below would move
    /// every time somebody rewrote a comment in `codec/mod.rs`.
    fn price_fixture() -> Vec<u8> {
        const WORDS: [&str; 16] = [
            "compress",
            "archive",
            "block",
            "dictionary",
            "literal",
            "match",
            "distance",
            "length",
            "price",
            "parse",
            "encoder",
            "table",
            "window",
            "offset",
            "stream",
            "symbol",
        ];
        let mut data = Vec::with_capacity(256 * 1024 + 64);
        let mut x: u32 = 0x1234_5678;
        while data.len() < 256 * 1024 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.extend_from_slice(WORDS[(x >> 5) as usize % WORDS.len()].as_bytes());
            if x & 0x300 == 0 {
                data.push(b' ');
            } else {
                data.extend_from_slice(b", ");
            }
            if x & 7 == 0 {
                data.push(b'\n');
            }
        }
        data
    }

    /// The shipped `balanced` price pair, pinned on data the tree cannot change.
    ///
    /// `codec::lz_balanced()` is a different lane from `LzParams::balanced()` (the
    /// dictionary path, pinned by `lz::tests::exact_literal_price_pins_the_balanced_parse`):
    /// this one runs the three-table literal blend plus the APM, so it is the parse
    /// `--profile balanced` really emits, and an earlier sweep moved it from (120, 64) to
    /// (100, 0) - the coder's own literal price times the identity, and the coder's
    /// own direct-bit term with no over-charge. Measured -0.564 % of archive on the
    /// tuning pool and -0.539 % on the full trees; the grid, and the reason the two
    /// settings cannot be tuned apart, are on `lz_balanced` and `models::price_dist`.
    ///
    /// The byte count is the point of the pin: a price change that moves the parse has
    /// to be justified across the corpora, not re-blessed here. All three settings are
    /// distinguishable on this fixture - in the same order the corpora put them in: the
    /// pair lands smallest, the shipped-but-one in the middle, and the honest literal
    /// with the over-charge kept is the largest, which is why half the change is a
    /// regression. At an earlier sweep `long_depth` 64 the three read **26,319 / 26,639 /
    /// 27,016 B**; an earlier sweep moved the finder to 32, which moved all three (a different
    /// parse) and re-measured them as **26,428 / 26,741 / 27,120 B**. The gaps are
    /// unchanged (-313/-692 B against -320/-697) and so is the ordering, so the pin still
    /// answers the question it was written for; the shipped number moved because the
    /// finder moved, not because a price did.
    #[test]
    fn the_balanced_profile_pins_its_price_pair() {
        let data = price_fixture();
        let lz = lz_balanced();
        assert_eq!(
            (lz.literal_price_percent, lz.dist_price_bias),
            (100, 0),
            "the shipped balanced pair moved"
        );
        let enc = encode(&data, Profile::Balanced);
        assert_eq!(enc.codec, CODEC_LZ, "balanced must pick the LZ lane here");
        assert_eq!(
            enc.payload.len(),
            26_428,
            "the balanced parse moved: {} bytes",
            enc.payload.len()
        );
    }

    /// The two candidate passes are both run when the schedule allows them to overlap.
    ///
    /// Three properties. The parallel payload equals the serial one, so the schedule
    /// cannot change an archive. The fixture really does have a second candidate that
    /// wins - otherwise "both ran" would be unobservable. And the winner is smaller
    /// than the plain candidate alone, which is the evidence that the tokenised job
    /// actually ran: a scope that dropped it would leave the plain payload.
    #[test]
    fn parallel_candidates_still_encode_both() {
        // The crate's own source: the "tree" shape, where the word lane is measured to
        // win (the earlier notes §2.105: tree -2.79 % at `fast`). `include_str!` keeps
        // the fixture deterministic and needs no corpus on disk.
        let mut data = Vec::new();
        for src in [
            include_str!("mod.rs"),
            include_str!("../lz/mod.rs"),
            include_str!("../cm.rs"),
        ] {
            data.extend_from_slice(src.as_bytes());
        }
        let (tok1, _two_len) = filters::words_encode_1b_with_two_len(&data);
        let tok2 = filters::words_encode(&data);
        let nonzero = |v: Vec<u8>| if v.is_empty() { usize::MAX } else { v.len() };

        let mut saw_a_second_candidate = false;
        for profile in [Profile::Fast, Profile::Balanced] {
            let (plain, word) = if profile == Profile::Fast {
                let fp = fast::FastParams {
                    rans: true,
                    ..fast::FastParams::fast()
                };
                (
                    fast::encode_block(&data, &fp).len(),
                    nonzero(fast::encode_tokenised_block_1b(&tok1, data.len(), &fp)).min(nonzero(
                        fast::encode_tokenised_block(&tok2, data.len(), &fp),
                    )),
                )
            } else {
                let p = lz_balanced();
                (
                    lz::encode_block(&data, &p).len(),
                    nonzero(lz::encode_tokenised_words_block_1b(&tok1, data.len(), &p)).min(
                        nonzero(lz::encode_tokenised_words_block(&tok2, data.len(), &p)),
                    ),
                )
            };
            if word < plain {
                saw_a_second_candidate = true;
            }
            let mut k = Knobs::default();
            k.parallel = true;
            let serial =
                encode_with_history(&data, profile, None, WordMode::Auto, Knobs::default());
            let par = encode_with_history(&data, profile, None, WordMode::Auto, k);
            assert_eq!(
                par.payload, serial.payload,
                "{:?}: the parallel schedule changed the payload",
                profile
            );
            assert_eq!(par.codec, serial.codec);
            assert!(
                par.payload.len() < plain,
                "{:?}: the payload must beat the plain candidate alone ({} vs {}), so a second candidate ran",
                profile,
                par.payload.len(),
                plain
            );
        }
        assert!(
            saw_a_second_candidate,
            "the fixture must give at least one profile a tokenised candidate that wins"
        );
    }
    #[test]
    fn store_roundtrip() {
        let data = b"nothing to see here".repeat(10);
        let mut out = Vec::new();
        decode(CODEC_STORE, FILTER_NONE, &data, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn entropy_extremes() {
        assert!(entropy_q8(&[0u8; 4096]) < 8);
        let mut x = 0x1234_5678u32;
        let mut v = Vec::new();
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v.push(x as u8);
        }
        assert!(entropy_q8(&v) > 7 * 256);
    }

    #[test]
    fn fast_and_lz_roundtrip() {
        let text = b"the quick brown fox jumps over the lazy dog\n".repeat(500);
        for profile in [Profile::Fast, Profile::Balanced, Profile::Max] {
            let enc = encode(&text, profile);
            let mut out = Vec::new();
            decode(
                enc.codec,
                enc.filter,
                enc.stored_bytes(&text),
                &mut out,
                text.len(),
            )
            .unwrap();
            assert_eq!(out, text, "profile {:?} codec {}", profile, enc.codec);
        }
    }

    #[test]
    fn rejects_wrong_length() {
        let data = b"abc".repeat(100);
        let enc = encode(&data, Profile::Balanced);
        let mut out = Vec::new();
        let err = decode(
            enc.codec,
            enc.filter,
            enc.stored_bytes(&data),
            &mut out,
            data.len() + 1,
        );
        assert!(err.is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn rejected_filter_is_never_recorded() {
        // Executable-looking noise: the chooser picks BCJ (dense 0xE8 calls) but
        // the gain gate rejects it, because the transform cannot shrink noise.
        // Before this was fixed the header still said `bcj`, so extraction applied
        // the inverse to raw bytes — silent corruption with a matching checksum.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut data = Vec::with_capacity(64 << 10);
        while data.len() < 64 << 10 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            data.push(0xE8);
            data.extend_from_slice(&x.to_le_bytes());
        }
        data.truncate(64 << 10);
        assert_eq!(choose_filter(&data), FILTER_BCJ);
        assert!(apply_filter(FILTER_BCJ, &data).is_none());
        for profile in [Profile::Fast, Profile::Balanced, Profile::Max] {
            let enc = encode(&data, profile);
            assert_ne!(enc.filter, FILTER_BCJ, "profile {:?}", profile);
            let mut out = Vec::new();
            decode(
                enc.codec,
                enc.filter,
                enc.stored_bytes(&data),
                &mut out,
                data.len(),
            )
            .unwrap();
            assert_eq!(out, data, "profile {:?} codec {}", profile, enc.codec);
        }
    }

    #[test]
    fn cm_candidate_is_conservative() {
        let text: Vec<u8> = b"SELECT alpha, beta FROM t WHERE gamma = 12;\n".repeat(300);
        assert!(cm_candidate(&text));
        let mut bin = vec![0u8; 6000];
        bin[..2].copy_from_slice(b"MZ");
        bin[100..104].copy_from_slice(&[0xff, 0x15, 0x00, 0x00]);
        assert!(!cm_candidate(&bin));
    }
    /// the format definition §5.2: filter ids 3, 4 and 5 are reserved and *not implemented* - no writer
    /// emits one, and a reader must refuse a block that names one rather than hand back the
    /// bytes untransformed. This is the test that keeps that paragraph honest: if a future
    /// change wires up a delta filter, this is where it has to be registered (and then the
    /// spec paragraph and the id change together).
    #[test]
    fn the_reserved_filter_ids_are_refused_not_decoded() {
        let data = b"0123456789abcdef".repeat(8);
        for (id, name) in [(3u8, "DELTA2"), (4, "DELTA4"), (5, "UP")] {
            assert!(
                apply_filter(id, &data).is_none(),
                "filter {id} is documented as never emitted, so no encode path may produce it"
            );
            let payload = vec![0xAAu8; data.len()];
            let mut out = Vec::new();
            let err = decode_with_dict(CODEC_STORE, id, &payload, &mut out, data.len(), None, None)
                .expect_err("a reserved filter id must be refused");
            // Reserved is corruption, not a capability gap: no conforming writer emits
            // 3/4/5, and an archive that declares itself readable and carries one is
            // damaged. Forward compatibility is the header's job (minor version, feature
            // bit), which is where `Unsupported` lives - see `check_filter` and
            // `the format definition` §5.2. The refusal must still name the filter, so a user with a
            // file in front of them learns which transform the archive claims.
            match err {
                Error::Corrupt(why) => assert!(
                    why.contains(name),
                    "filter {id} must name {name} in its refusal, got {why:?}"
                ),
                other => panic!("filter {id} must be corruption, got {other:?}"),
            }
            assert!(out.is_empty(), "filter {id} produced bytes before refusing");
        }
    }

    /// The `fastest` profile's whole contract, in one test: the payload it emits is a
    /// **method 15** raw token stream (the LZ4-class grammar of §5.1.1.3, with no entropy
    /// stage in front of it), the block header names no filter, and the bytes come back.
    /// Method 15 is the lane because it is faster in both directions than the method 3
    /// stream this profile shipped with: 244 MB/s pack against 47-83 and 2.056 against
    /// ~1.9, plus a decode that stays in the same class. Method 3 is still what a reader
    /// since 1.0 decodes; method 15 is declared by `FAST_LZ4` in the header, so an older
    /// reader refuses the archive instead of meeting the byte at a block.
    ///
    /// If a future change lets a stage back in (`rans: true`, methods 7/12/13/14) this test
    /// fails on the method byte, which is the point: the profile's speed claim is the
    /// absence of that stage, not a comment.
    #[test]
    fn the_fastest_profile_emits_a_bare_method_15_token_stream() {
        let mut text = Vec::new();
        while text.len() < 192 * 1024 {
            text.extend_from_slice(
                b"the compressor initialise the dictionary entries and then the parser                   walks the chain, one probe per position
",
            );
        }
        let enc = encode(&text, Profile::Fastest);
        assert_eq!(enc.codec, CODEC_FAST, "fastest is the token lane");
        assert_eq!(enc.filter, FILTER_NONE, "fastest applies no filter");
        assert!(!enc.history, "fastest keeps independent blocks");
        assert!(
            matches!(enc.payload.first(), Some(&fast::METHOD_TOKENS_LZ4)),
            "expected method 15, got {:?}",
            enc.payload.first()
        );
        let mut out = Vec::new();
        decode_with_dict(
            enc.codec,
            enc.filter,
            &enc.payload,
            &mut out,
            text.len(),
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("fastest payload must decode: {e:?}"));
        assert_eq!(out, text, "fastest round-trip changed the bytes");

        // The parse is one probe per position and no stage: the two facts the method byte
        // above rests on.
        let p = fastest_params(text.len(), &Knobs::default());
        assert_eq!(p.depth, 1);
        assert!(p.lz4, "method 15 is the lane this profile ships");
        assert!(!p.rans && !p.huff && !p.wide && !p.split);

        // Already-compressed data goes to the container's store, not to a method-0 payload
        // one byte larger than the block.
        let mut noise = Vec::with_capacity(96 * 1024);
        let mut x: u64 = 0x9E37_79B1_85EB_CA87;
        while noise.len() < 96 * 1024 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            noise.extend_from_slice(&x.to_le_bytes());
        }
        noise.truncate(96 * 1024);
        let enc = encode(&noise, Profile::Fastest);
        assert_eq!(enc.codec, CODEC_STORE, "random data must store");
        assert!(enc.payload.is_empty(), "a stored block owns no payload");
    }

    /// the format definition §5.1.1 method 0: the lanes' own stored form. No archive written by this
    /// version carries one at block level (the chooser turns it into codec 0), but a reader
    /// must accept it, and all three lanes that have one must agree on the byte.
    #[test]
    fn the_lane_store_form_decodes_in_every_lane_that_has_one() {
        let data = b"stored inside the lane, not the container".repeat(8);
        for codec in [CODEC_FAST, CODEC_LZ, CODEC_PQ] {
            let mut payload = vec![0u8];
            payload.extend_from_slice(&data);
            let mut out = Vec::new();
            decode_with_dict(
                codec,
                FILTER_NONE,
                &payload,
                &mut out,
                data.len(),
                None,
                None,
            )
            .unwrap_or_else(|e| panic!("codec {codec} method 0 must decode: {e:?}"));
            assert_eq!(out, data, "codec {codec} method 0 changed the bytes");
        }
    }
}
