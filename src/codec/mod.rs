//! Block codec façade: the per-block chooser that makes one format cover the
//! niches the earlier format, CAT and the original engine each won separately.
//!
//! Engine lineage: `fast` and `lz` and `cm` are the original engine's engines (see `NOTICE.md`).
//! The choice logic, the profile table and the filter policy are new, and follow
//! the measurements in `the design notes` §6 and `the design notes` §2 and §6.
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
/// Context memory the PAQ-class lane gets inside the archive: 2^28 slots of two bytes,
/// i.e. 512 MiB of tables plus 8 MiB of match tables. Measured peak RSS on an 8 MiB block
/// is 372 MiB, because a small block only touches part of the table, but the charge has to
/// cover the allocation, not the residency.
///
/// Measured on a 32 MiB enwik8 block, which is `Profile::Max`'s geometry: 2^28 gives
/// 4.645 at 0.633 MB/s against the CM lane's 4.567 at 0.425. A 2^29 table would be denser
/// still - the whole-corpus ladder gains 0.94 % per doubling - but it doubles the charge
/// below, and at the default 1 GiB budget that costs more workers than the ratio is worth.
const PQ_MEM_BITS: u32 = 28;

/// Bytes a block of `len` will allocate while the PAQ lane encodes it, or 0 if the lane
/// will not run. The writer's pool budget is sized from this per block, because charging
/// the lane's 512 MiB for every block of the profile would run one worker on corpora where
/// the lane never fires (silesia) and cost 5x the wall time for no ratio.
pub fn pq_block_memory(profile: Profile, len: usize) -> u64 {
    if profile == Profile::Ultra && len >= (8 << 20) {
        (1u64 << PQ_MEM_BITS) * 2 + (2 * (1u64 << PQ_MEM_BITS.min(20)) * 4)
    } else {
        0
    }
}

/// Filter ids. Applied before the codec and inverted after it.
pub const FILTER_NONE: u8 = 0;
pub const FILTER_BCJ: u8 = 1;
pub const FILTER_RECORDS: u8 = 2;

/// Per mille of sampled 24-byte runs a block must share with the previous block
/// before the (expensive) sample encode is even tried. Measured long-match
/// coverage: versioned snapshots 371, JSON chunks 251, media 0-225, Silesia
/// 45-163, a source tree 47, enwik8 18. Matches inside the block's own window are
/// already free, so only a tenth of the sampled runs crossing the boundary is
/// worth a second opinion; below that the block stays independent.
pub const HISTORY_MIN_COVERAGE_PM: u32 = 100;

/// Per mille at which a block that looks incompressible on its own is still
/// coded against its history. A copied chunk is random to the entropy probe and
/// free to the LZ lane; without this, the probe would store it and throw the
/// match away.
pub const HISTORY_STRONG_PM: u32 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Store, or the token lane. For backups of already-compressed data and for
    /// the fastest interactive use.
    Fast,
    /// Fast lane vs LZ, smaller wins. The default.
    Balanced,
    /// LZ vs context mixing, smaller wins, CM only where it pays.
    Max,
    /// The densest point *on text*: [`Profile::Max`]'s geometry and lane, except that
    /// text-like blocks of 8 MiB or more go through the PAQ-class lane instead of the CM
    /// lane. It is not a universal densest point - on log data the CM lane is 5.1 %
    /// denser in the archive (14.678 against 13.923 on the 10 MB corpus) because the PAQ
    /// lane's word contexts carry nothing on machine-formatted lines, and on csv the two
    /// are a dead heat (9.184 against 9.179). Where logs or record streams dominate, use
    /// `Max`.
    ///
    /// Measured per block on enwik8 against the CM lane in the same geometry: 8 MiB
    /// 4.517 at 0.689 MB/s against 4.431 at 0.492, 16 MiB 4.577 against 4.487, 32 MiB
    /// 4.645 against 4.567 - denser *and* faster from 8 MiB up, because the CM lane's
    /// 2^26 counters collide where the PAQ lane's 2^28 blocks do not. It is a separate
    /// profile rather than part of `Max` because it allocates 512 MiB of tables per block
    /// against the CM lane's 128, so at the default 1 GiB budget only one block runs at a
    /// time and the LZ trial of the next block no longer overlaps the coder: 253 s for a
    /// 100 MB enwik8 archive against `max`'s 88-95 s (221 s at `--memory 4G`, 310 s at 2G:
    /// this host is noisy when one worker is running). `Max` keeps its speed story;
    /// `Ultra` spends it on 1.6 % of ratio.
    Ultra,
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
    pub fn name(self) -> &'static str {
        match self {
            Profile::Fast => "fast",
            Profile::Balanced => "balanced",
            Profile::Max => "max",
            Profile::Mid => "mid",
            Profile::Ultra => "ultra",
        }
    }

    pub fn block_size(self) -> usize {
        match self {
            // 1 MiB keeps every block decodable at once on a small machine and
            // bounds the CM tables; CAT measured 4 MiB as its default and 64 MiB
            // as dedupe-hostile, so the three profiles bracket that range.
            // Max uses 32 MiB because the CM model and the LZ window are reset per
            // block: measured enwik8 4.469 -> 4.530, tree 5.403 -> 5.474, Silesia
            // 4.471 -> 4.489, versioned 15.896 (16 MiB) -> 27.554 (32 MiB) ->
            // 48.912 (64 MiB). The last step makes single files one or two blocks
            // and wastes the 24-thread pool, so the default stops at 32 MiB.
            Profile::Fast => 1 << 20,
            Profile::Balanced => 4 << 20,
            Profile::Max => 32 << 20,
            // See `Profile::Mid`: eight megabytes is where the block count overtakes
            // the thread pool on every corpus above 100 MB while the model reset
            // still costs about a percent.
            Profile::Mid => 8 << 20,
            Profile::Ultra => 32 << 20,
        }
    }
}

/// What the chooser decided, and why (the reason is kept for `cat info` and for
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
    pub payload: Vec<u8>,
    pub reason: Reason,
    /// The payload references the previous block as a dictionary (LZ method 5).
    /// The block header carries the same fact; this is how the writer learns it.
    pub history: bool,
}

impl Encoded {
    pub fn stored(data: &[u8], reason: Reason) -> Self {
        Encoded {
            codec: CODEC_STORE,
            filter: FILTER_NONE,
            payload: data.to_vec(),
            reason,
            history: false,
        }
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

/// True when a store is almost certainly the right answer. The thresholds come
/// from the earlier format's entropy gate (7.95 bits) and CAT's probe: both avoided the encoder
/// on media/random and paid only ~1e-5 overhead.
pub fn looks_incompressible(data: &[u8]) -> bool {
    if data.len() < 256 {
        return false;
    }
    let s = sample(data, 1 << 16);
    entropy_q8(&s) >= (7.95 * 256.0) as u32
}

/// Choose a filter for this block. Filters are only ever applied to the LZ lane;
/// CM is measured to lose with the word/columnar transforms in front of it
/// (the original engine: +0.70 % word, +7 % columnar on `nci`).
pub fn choose_filter(data: &[u8]) -> u8 {
    // Header sniff catches the first block of an executable; continuation blocks
    // are recognised by call density (0xE8/0xE9). On the benchmark's binaries a
    // 12-permille threshold catches cargo 17/20, python314 27, shell32 18/17 and
    // the 14-permille DLLs, while text sits at 1-3 and random data at ~7.8.
    if data.len() >= 4096
        && (filters::sniff_executable(data)
            || filters::call_density_per_mille(&data[..data.len().min(64 << 10)]) >= 12)
    {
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
        _ => None,
    }
}

/// Invert a filter in place.
pub fn undo_filter(filter: u8, data: &mut [u8]) {
    if filter == FILTER_BCJ {
        filters::x86_bcj(data, true);
    }
}

/// Encode one block at `profile`, with no history prefix.
pub fn encode(data: &[u8], profile: Profile) -> Encoded {
    encode_with_history(data, profile, None)
}

/// Encode one block, optionally letting the LZ lane reference the block that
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
) -> Encoded {
    if data.len() < 64 {
        return Encoded::stored(data, Reason::StoredTiny);
    }
    // History is only usable below the dictionary method's block limit, and only
    // where the block shares long runs with its predecessor. The coverage is
    // measured once here because two decisions read it: whether the store probe
    // may reject the block, and whether the LZ lane gets the prefix.
    let history = history.filter(|(_, h)| !h.is_empty() && data.len() <= lz::MAX_DICT_BLOCK);
    let coverage = match history {
        Some((_, h)) => long_match_coverage(data, h),
        None => 0,
    };
    if looks_incompressible(data) && coverage < HISTORY_STRONG_PM {
        return Encoded::stored(data, Reason::StoredIncompressible);
    }

    // A block that is a near-copy of its predecessor is coded as the XOR against
    // it: a version series differs in a few hundred small regions (99.961 % of the
    // bytes identical on the measured corpus), and the XOR turns that into zero
    // runs. The trial is a fast-coder sample on both forms, so a block that is not
    // a near-duplicate keeps the normal path.
    if let Some((_id, hist)) = history {
        if prev_delta_wins(data, hist) {
            let mut delta = data.to_vec();
            filters::prev_xor(hist, &mut delta);
            // The delta is a transform, not a coder choice: it follows the same
            // profile ladder as an ordinary block, so a fast run stays fast.
            let (mut payload, mut codec, mut reason) = if profile == Profile::Fast {
                (
                    fast::encode_block(&delta, &fast::FastParams::fast()),
                    CODEC_FAST,
                    Reason::FastWon,
                )
            } else {
                (
                    lz::encode_block(&delta, &lz_max()),
                    CODEC_LZ,
                    Reason::LzWon,
                )
            };
            // The delta is cheap for LZ; CM can still win on the residual, but it
            // costs a full pass, so it is only tried when the block is small.
            if matches!(profile, Profile::Max | Profile::Mid) && delta.len() <= 4 << 20 {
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
                };
            }
        }
    }

    // The header may only name a filter that the payload actually carries. A
    // rejected filter (gain gate or self-verify) must fall back to `none`, or
    // extraction would invert a transform that was never applied.
    let requested = choose_filter(data);
    let (filter, filtered) = match apply_filter(requested, data) {
        Some(v) => (requested, v),
        None => (FILTER_NONE, data.to_vec()),
    };

    let fast_payload = fast::encode_block(&filtered, &fast::FastParams::fast());
    let fast_wins = fast_payload.len() + 1 < data.len();

    match profile {
        Profile::Fast => {
            if fast_wins {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Balanced => {
            let lz_payload = lz::encode_block(&filtered, &lz_balanced());
            if lz_payload.len() < fast_payload.len() && lz_payload.len() < data.len() {
                Encoded {
                    codec: CODEC_LZ,
                    filter,
                    payload: lz_payload,
                    reason: Reason::LzWon,
                    history: false,
                }
            } else if fast_wins {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Max | Profile::Mid | Profile::Ultra => {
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
            let cm_cap = if matches!(profile, Profile::Ultra) {
                64 << 20
            } else {
                4 << 20
            };
            // An executable block carries the BCJ filter, and CM+BCJ beats the LZ
            // path on every executable measured (bash.exe 2.642 -> 2.794,
            // cargo.exe 3.361 -> 3.519, git.exe 2.171 -> 2.206, the three DLLs by
            // 6-15 %), so the size cap - which exists to stop CM trials on media
            // and archives, where CM loses - is the wrong gate for it. `mid` keeps
            // the old cap: its promise is speed, and this changes a 32 MiB
            // executable block from 8.8 s to 40 s. Measured on the binaries
            // corpus: max 3.053 -> 3.407 (+11.6 %) for 4.5x the pack time, which
            // is within 1.5 % of `ultra` at a quarter of its time.
            let exe_like = filter == FILTER_BCJ
                && matches!(profile, Profile::Max | Profile::Ultra);
            let cm_possible =
                data.len() <= 64 << 20 && (cm_candidate(data) || data.len() <= cm_cap || exe_like);
            // The greedy pre-pass only pays where CM can win by a wide margin, and
            // that is text: on mixed or binary blocks it would be one more pass over
            // 32 MiB for nothing (media and the executables measured slower).
            let text_candidate = cm_candidate(data);
            let mut cm_payload: Option<Vec<u8>> = None;
            let mut pq_selected = false;
            // `None` means "no LZ result at all": on a text block where CM has
            // already beaten the greedy parse by a margin the DP parse cannot
            // recover, the lz_max pass is skipped rather than paid for and thrown
            // away. It was the larger half of a text block's non-CM time.
            let (lz_payload, lz_history) = match use_history {
                Some((id, hist)) => (
                    Some(lz::encode_dict_block(&filtered, &lz_max(), hist, id)),
                    true,
                ),
                None if text_candidate && cm_possible => {
                    let greedy = lz::encode_block(&filtered, &lz::LzParams::greedy());
                    if greedy.len().saturating_mul(20) > data.len() {
                        let mut cmp = cm::CmParams::max();
                        cmp.mem_bits = cm_mem_bits(profile, data.len());
                        // `max` and `ultra` are the ratio profiles, so they take the
                        // pair-counter model on digit-light text; `mid` keeps the faster
                        // V11 lane because that is what its name promises. Measured on
                        // canterbury this is the first configuration that beats
                        // `zpaq -m5` on ratio *and* speed: see the measurement log 34.3.
                        let dense_text = matches!(profile, Profile::Max | Profile::Ultra)
                            && digit_pct(data) <= 5;
                        let cm_try = if cm_candidate(data) {
                            if dense_text {
                                cm::encode_tuned_v20_pair_block(&filtered, &cmp)
                            } else {
                                cm::encode_tuned_v11_apm_block(&filtered, &cmp)
                            }
                        } else {
                            let mut wide = cm::CmParams::wide();
                            wide.mem_bits = cm_mem_bits(profile, data.len());
                            cm::encode_wide_best(&filtered, &wide)
                        };
                        // CM has to be ahead by more than the DP parse can recover
                        // (the same 10 % the greedy pre-pass is built around, plus a
                        // margin) before the full LZ pass is skipped.
                        let decisive = cm_try.len().saturating_mul(100)
                            < greedy.len().saturating_mul(88);
                        let decided = cm_try.len() < greedy.len();
                        cm_payload = Some(cm_try);
                        if decided && decisive {
                            (None, false)
                        } else if decided {
                            (Some(greedy), false)
                        } else {
                            (Some(lz::encode_block(&filtered, &lz_max())), false)
                        }
                    } else {
                        (Some(lz::encode_block(&filtered, &lz_max())), false)
                    }
                }
                None => (Some(lz::encode_block(&filtered, &lz_max())), false),
            };
            let lz_payload = lz_payload.unwrap_or_default();
            let mut best = if !lz_payload.is_empty() && lz_payload.len() < fast_payload.len() {
                Encoded {
                    codec: CODEC_LZ,
                    filter,
                    payload: lz_payload,
                    reason: Reason::LzWon,
                    history: lz_history,
                }
            } else {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                    history: false,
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
            let lz_is_decisive = best.payload.len().saturating_mul(20) < data.len();
            // A block the LZ pass could not shrink to 98 % is incompressible
            // (media containers, random data, encrypted payloads). CM reaches
            // ~1.00 on those too, never 0.9, so the trial is pure cost: the media
            // corpus held 2.758 at 104 s before this guard and 151 s with the
            // wider V5 model, for byte-identical output.
            let lz_is_hopeless = best.payload.len().saturating_mul(100) >= data.len() * 98;
            // Where the PAQ lane is eligible it *replaces* the CM trial rather than
            // following it. Running both and keeping the smaller is what the first
            // version did, and it cost the sum of the two models per block: a 100 MB
            // enwik8 archive took 141 s against 141 s of model time and came out at
            // 0.71 MB/s, when the whole point was that this lane is also the faster one
            // on a big text block. The `best.payload` comparison below still protects
            // LZ wins, so nothing regresses where the model is the wrong choice.
            let pq_eligible =
                profile == Profile::Ultra && data.len() >= (8 << 20) && prose_like(data);
            if cm_payload.is_none() && cm_possible && !lz_is_decisive && !lz_is_hopeless
                && !pq_eligible
            {
                // Text blocks take the original engine's text path: model V4, adaptive counters,
                // text-tuned rates, and a 2^26 counter table. The table raises
                // enwik8 4.315 -> 4.469 and Silesia 4.193 -> 4.471; 2^27 adds only
                // 0.04 % for twice the memory, so 2^26 is the point.
                let mut cmp = cm::CmParams::max();
                cmp.mem_bits = cm_mem_bits(profile, data.len());
                cm_payload = Some(if cm_candidate(data) {
                    cm::encode_tuned_v11_apm_block(&filtered, &cmp)
                } else {
                    let mut wide = cm::CmParams::wide();
                    wide.mem_bits = cm_mem_bits(profile, data.len());
                    cm::encode_wide_best(&filtered, &wide)
                });
            }
            // The crossover is measured per block on enwik8: 8 MiB 4.517 at 0.689 MB/s
            // against the CM lane's 4.431 at 0.492, 16 MiB 4.577 against 4.487, 32 MiB
            // 4.645 against 4.567 - the PAQ lane is denser *and* faster from 8 MiB up.
            // Below that its 512 MiB of tables warm up too slowly to pay: a 4 MiB block
            // came out 1.8 % denser and 1.7x slower.
            if pq_eligible {
                cm_payload = Some(pq::encode_block(&filtered, PQ_MEM_BITS));
                pq_selected = true;
            }
            if let Some(cm_try) = cm_payload {
                if cm_try.len() < best.payload.len() {
                    best = Encoded {
                        codec: if pq_selected { CODEC_PQ } else { CODEC_CM },
                        filter,
                        payload: cm_try,
                        reason: if pq_selected { Reason::PqWon } else { Reason::CmWon },
                        history: false,
                    };
                }
            }
            if best.payload.len() >= data.len() {
                Encoded::stored(data, Reason::StoredIncompressible)
            } else {
                best
            }
        }
    }
}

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
    filters::prev_xor(&history[start..], &mut delta);
    let plain = fast::encode_block(raw, &fast::FastParams::fast());
    let with = fast::encode_block(&delta, &fast::FastParams::fast());
    with.len().saturating_mul(2) < plain.len()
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

/// Cheap pre-check for the CM lane: the original engine's mixer loses on executables and on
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
fn cm_mem_bits(profile: Profile, len: usize) -> u32 {
    let cap = if matches!(profile, Profile::Ultra) { 27 } else { 26 };
    // Testing hook: `CAT_CM_BITS` pins the table size so two settings can be
    // measured in one build, interleaved. Same purpose as `CM_EXP` in
    // `a measurement probe`. A pinned size is declared in the payload as usual, so an
    // archive written with it decodes without the variable set.
    if let Ok(v) = std::env::var("CAT_CM_BITS") {
        if let Ok(v) = v.parse::<u32>() {
            return v.clamp(16, 30);
        }
    }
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

/// Decode one payload into `out`, which must end up exactly `expected_len` bytes
/// longer. Any inconsistency is an error; `out` is rolled back on failure so a
/// caller never sees a half block.
pub fn decode(codec: u8, filter: u8, payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    decode_with_dict(codec, filter, payload, out, expected_len, None)
}

/// Decode one payload that may reference `dict` as history (LZ method 5).
pub fn decode_with_dict(
    codec: u8,
    filter: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    dict: Option<&[u8]>,
) -> Result<()> {
    let start = out.len();
    let res = match codec {
        CODEC_STORE => {
            if payload.len() != expected_len {
                return Err(Error::LengthMismatch {
                    expected: expected_len,
                    actual: payload.len(),
                });
            }
            out.extend_from_slice(payload);
            Ok(())
        }
        CODEC_FAST => fast::decode_block(payload, out, expected_len),
        CODEC_LZ => match dict {
            Some(d) => lz::decode_block_with_dicts(payload, out, expected_len, &|_id| Some(d)),
            None => lz::decode_block(payload, out, expected_len),
        },
        CODEC_CM => cm::decode_block(payload, out, expected_len, &cm::CmParams::wide()),
        CODEC_PQ => pq::decode_block(payload, out, expected_len),
        other => Err(Error::Unsupported(match other {
            _ => "unknown block codec",
        })),
    };
    if let Err(e) = res {
        out.truncate(start);
        return Err(e);
    }
    if out.len() - start != expected_len {
        out.truncate(start);
        return Err(Error::LengthMismatch {
            expected: expected_len,
            actual: payload.len(),
        });
    }
    match filter {
        FILTER_NONE => {}
        filters::FILTER_PREV => {
            let reference = dict.ok_or(Error::Corrupt("prev filter without history"))?;
            if reference.len() < expected_len {
                return Err(Error::Corrupt("prev filter reference too short"));
            }
            out.truncate(start + expected_len);
            filters::prev_xor(reference, &mut out[start..]);
        }
        FILTER_RECORDS => {
            let decoded = records::decode(&out[start..], expected_len)?;
            out.truncate(start);
            out.extend_from_slice(&decoded);
        }
        other => undo_filter(other, &mut out[start..]),
    }
    Ok(())
}

/// The balanced LZ operating point.
///
/// the original engine's `balanced()` preset uses the binary-tree finder. On this container's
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
    p.parse_alts = [None, None];
    p.long_depth = Some(64);
    p.use_bt = false;
    p.fast_lengths = true;
    p.lit_mix = false;
    p.lit_mix_inputs = 2;
    p.dp_slots = 1;
    p
}

/// The max LZ operating point: the strong parse, but not the original engine's 1024-deep walk.
///
/// the original engine's `max()` measured 109 s on an 8 MiB text block against 15 s for this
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
    p.parse_alts = [None, None];
    p.use_bt = false;
    p.fast_lengths = false;
    p.lit_ctx_bits = 6;
    p.lit_mix = true;
    p.lit_mix_inputs = 3;
    p.dp_slots = 3;
    p
}

/// The stored-byte checksum used by the container.
pub fn stored_digest(payload: &[u8]) -> u64 {
    xxh64(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            decode(enc.codec, enc.filter, &enc.payload, &mut out, text.len()).unwrap();
            assert_eq!(out, text, "profile {:?} codec {}", profile, enc.codec);
        }
    }

    #[test]
    fn rejects_wrong_length() {
        let data = b"abc".repeat(100);
        let enc = encode(&data, Profile::Balanced);
        let mut out = Vec::new();
        let err = decode(enc.codec, enc.filter, &enc.payload, &mut out, data.len() + 1);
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
            decode(enc.codec, enc.filter, &enc.payload, &mut out, data.len()).unwrap();
            assert_eq!(out, data, "profile {:?} codec {}", profile, enc.codec);
        }
    }

    #[test]
    fn cm_candidate_is_conservative() {        let text: Vec<u8> = b"SELECT alpha, beta FROM t WHERE gamma = 12;\n".repeat(300);
        assert!(cm_candidate(&text));
        let mut bin = vec![0u8; 6000];
        bin[..2].copy_from_slice(b"MZ");
        bin[100..104].copy_from_slice(&[0xff, 0x15, 0x00, 0x00]);
        assert!(!cm_candidate(&bin));
    }
}
