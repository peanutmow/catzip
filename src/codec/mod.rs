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
use crate::{cm, fast, lz, records};

/// Codec ids as written in the block header. Frozen at format 1.0.
pub const CODEC_STORE: u8 = 0;
pub const CODEC_FAST: u8 = 1;
pub const CODEC_LZ: u8 = 2;
pub const CODEC_CM: u8 = 3;

/// Filter ids. Applied before the codec and inverted after it.
pub const FILTER_NONE: u8 = 0;
pub const FILTER_BCJ: u8 = 1;
pub const FILTER_RECORDS: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Store, or the token lane. For backups of already-compressed data and for
    /// the fastest interactive use.
    Fast,
    /// Fast lane vs LZ, smaller wins. The default.
    Balanced,
    /// LZ vs context mixing, smaller wins, CM only where it pays.
    Max,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Profile::Fast => "fast",
            Profile::Balanced => "balanced",
            Profile::Max => "max",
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
}

impl Encoded {
    pub fn stored(data: &[u8], reason: Reason) -> Self {
        Encoded {
            codec: CODEC_STORE,
            filter: FILTER_NONE,
            payload: data.to_vec(),
            reason,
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

/// Encode one block at `profile`.
///
/// The order is the design's: reject incompressible data, apply the filter, then
/// trial the engines the profile allows and keep the smallest payload. Ties go to
/// the cheaper decoder (fast before LZ before CM), so the chooser never spends
/// decode time for nothing.
pub fn encode(data: &[u8], profile: Profile) -> Encoded {
    if data.len() < 64 {
        return Encoded::stored(data, Reason::StoredTiny);
    }
    if looks_incompressible(data) {
        return Encoded::stored(data, Reason::StoredIncompressible);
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
                }
            } else if fast_wins {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
                }
            } else {
                Encoded::stored(data, Reason::StoredIncompressible)
            }
        }
        Profile::Max => {
            let lz_payload = lz::encode_block(&filtered, &lz_max());
            let mut best = if lz_payload.len() < fast_payload.len() {
                Encoded {
                    codec: CODEC_LZ,
                    filter,
                    payload: lz_payload,
                    reason: Reason::LzWon,
                }
            } else {
                Encoded {
                    codec: CODEC_FAST,
                    filter,
                    payload: fast_payload,
                    reason: Reason::FastWon,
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
            if data.len() <= 64 << 20
                && (cm_candidate(data) || data.len() <= 4 << 20)
            {
                // Text blocks take the original engine's text path: model V4, adaptive counters,
                // text-tuned rates, and a 2^26 counter table. The table raises
                // enwik8 4.315 -> 4.469 and Silesia 4.193 -> 4.471; 2^27 adds only
                // 0.04 % for twice the memory, so 2^26 is the point.
                let mut cmp = cm::CmParams::max();
                cmp.mem_bits = 26;
                let cm_payload = if cm_candidate(data) {
                    cm::encode_tuned_adapt_block(&filtered, &cmp)
                } else {
                    let mut wide = cm::CmParams::wide();
                    wide.mem_bits = 26;
                    cm::encode_block(&filtered, &wide)
                };
                if cm_payload.len() < best.payload.len() {
                    best = Encoded {
                        codec: CODEC_CM,
                        filter,
                        payload: cm_payload,
                        reason: Reason::CmWon,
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

/// Cheap pre-check for the CM lane: the original engine's mixer loses on executables and on
/// already-compressed data, wins on text/records. The detector is deliberately
/// conservative — a block that is not clearly text skips the (very slow) trial.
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
        CODEC_LZ => lz::decode_block(payload, out, expected_len),
        CODEC_CM => cm::decode_block(payload, out, expected_len, &cm::CmParams::wide()),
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
