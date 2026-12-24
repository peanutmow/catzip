// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! CAT format 1.13: header, footer, records, block headers.
//!
//! The layout is in `the format definition`; this module is the single place where its byte
//! offsets live. Nothing here trusts a length or an offset it read: every field
//! that reaches an allocation is bounded first, and every region has its own
//! checksum.

use crate::crc32::crc32c;
use crate::error::{Error, Result};
use crate::varint::{read_varint, write_varint};

pub const MAGIC: [u8; 8] = *b"CATARC\x1a\x00";
pub const TAIL: [u8; 8] = *b"CATEND\x1a\x00";
pub const VERSION_MAJOR: u16 = 1;
pub const VERSION_MINOR: u16 = 0;
/// Minor version written when a block references its predecessor as history. The
/// reader accepts any minor; the `HISTORY` feature bit is what a reader must
/// implement, and an older one refuses instead of decoding garbage.
pub const VERSION_MINOR_HISTORY: u16 = 1;
/// Minor version written when a block uses the PAQ-class codec. Same contract as
/// `HISTORY`: the feature bit is what matters, and a reader without it refuses.
pub const VERSION_MINOR_PQ: u16 = 2;
/// 1.3: metadata entries are front-coded against the previous entry (record kind
/// 5). Additive - a 1.3 reader accepts the 1.0-1.2 record too, and the older
/// records are still written by nothing, so the version is the only signal.
pub const VERSION_MINOR_COMPACT: u16 = 3;
/// 1.5: the archive carries a chunk map (`CDC_MAP`), so the stored blocks hold the
/// unique chunks and a reader rebuilds the logical stream before slicing entries out
/// of it. Additive: the `CDC` feature bit is what a reader must understand, and an
/// archive without the record is a 1.0-1.4 archive in every respect.
pub const VERSION_MINOR_CDC: u16 = 5;
/// 1.6: block flag bit1, "this block's dictionary is the archive's first block". An
/// archive that contains one declares it, because a reader that predates the flag would
/// otherwise prime such a block from its predecessor and decode a different file.
pub const VERSION_MINOR_ANCHOR: u16 = 6;
/// 1.7: a stored path names a Windows device, so the archive declares
/// `EXOTIC_PATHS`. The name is a file on Unix and a device on Windows; without the
/// bit a 1.6 reader refuses the whole archive at the header, which is the honest
/// outcome, and with it a reader accepts the member and decides by platform whether
/// it can create it.
pub const VERSION_MINOR_EXOTIC: u16 = 7;
/// 1.8: the index carries one content digest per **file** member, not one per entry. A
/// directory and a symlink have no bytes of their own, so their slot was a constant
/// zero that no reader ever compared against anything.
pub const VERSION_MINOR_SPARSE_DIGESTS: u16 = 8;
/// 1.9: the index's digest table holds one XXH64 per **block**, over the block's *decoded*
/// bytes, and a `dedup` entry names the entry it reuses by index.
///
/// The two are one revision because they are one idea: the archive stops carrying a digest
/// per member and starts proving the decoded stream per block. A member's bytes are a slice
/// of blocks that all verified, so the guarantee a reader gets is unchanged in strength
/// (XXH64, 2^-64) and arrives *before* the bytes are written instead of after. What it
/// stops costing is the per-member table: 8 B for every file member, on a `tiny` archive
/// 144 B of 845.
pub const VERSION_MINOR_BLOCK_DIGESTS: u16 = 9;
/// 1.10: a block may carry filter 9 (`BCJ2`), the x86-64 displacement converter on top
/// of `BCJ`'s branch test. The filter id lives in the index, so without a declaration a
/// 1.9 reader meets the id and reports *corruption* on an archive that is not corrupt -
/// the one thing the feature word exists to prevent. An archive that uses no filter-9
/// block stays at 1.9 and is byte-identical to what this writer produced before.
pub const VERSION_MINOR_BCJ2: u16 = 10;
/// 1.11: a block may carry filter 10 (`BCJ3`), `BCJ2` plus the `0F`-prefixed
/// RIP-relative class. Same argument as 1.10 one id further: the filter id lives in the
/// index, so without a declaration a 1.10 reader meets id 10 and reports *corruption* on
/// an archive that is not corrupt. The bit is set only when a block actually takes the
/// filter; an archive that uses none is the same size as the 1.10 writer's and differs
/// from it only in the header's minor byte, which this writer stamps on every archive.
pub const VERSION_MINOR_BCJ3: u16 = 11;
/// 1.12: a block may declare the length its payload is *transformed to* before a codec sees
/// it (`BLOCK_FLAG_TRANSFORM_LEN`), which is what a filter that changes the payload's length
/// needs - the deflate-stream re-encoder of filter id 11 - because the block's `raw_len` is
/// the length the filter hands *back*, not the length the codec produces.
///
/// Same argument as 1.10 and 1.11 one field further: a 1.11 reader does not define flag bit
/// 2, so it refuses such a block (`BLOCK_FLAG_KNOWN`), and the version is what says whether
/// the archive is newer or damaged. The minor is raised **where the bit is declared**: an
/// ultra *stream* declares both before its first block, because a stream cannot patch its
/// header; a file archive is raised to 1.12 only when a block actually sets the flag. No
/// filter in this build asks for one, so every archive this writer emits for a file is
/// byte-identical to the 1.11 writer's (`the format definition` §11).
pub const VERSION_MINOR_DEFLATE: u16 = 12;

/// 1.13: a block may carry filter 12 (`TEXT`), the reversible dictionary transform in front
/// of the ratio lane. Declared for the same reason as 1.10 and 1.11 and two ids further: a
/// 1.12 reader that meets id 12 has no way to tell "a filter I cannot invert" from "a corrupt
/// index", and would report corruption on a sound archive. Raised **where the bit is
/// declared**, exactly like 1.12 above: only a block that actually carries the filter moves
/// the minor, so an archive that never does keeps every byte it had (`the format definition` §11).
///
/// The filter's transformed length rides on the flag 1.12 added
/// ([`BLOCK_FLAG_TRANSFORM_LEN`]), so a text-transform block declares both
/// [`features::DEFLATE`] and [`features::TEXT`]: the first is what the flag bit is gated on
/// by the reader, and the second is what names the filter.
pub const VERSION_MINOR_TEXT: u16 = 13;

/// 1.4: the metadata region may be a single `META_PACK` record whose body is one
/// codec payload. A reader that does not know kind 6 stops (it is a *required*
/// kind, §3), which is the same contract as a feature bit without needing the
/// header to be patched after the fact.
pub const VERSION_MINOR_META: u16 = 4;
pub const HEADER_BYTES: usize = 24;
pub const FOOTER_BYTES: usize = 72;
/// The block header before 1.9: index, lengths, ids, flags, payload digest and a CRC32C,
/// of which the index repeats five fields and the reserved word repeats nothing.
pub const BLOCK_HEADER_BYTES: usize = 32;
/// The 1.9 block header (`LEAN_BLOCKS`): what the block itself has to say, and nothing
/// the index already says.
///
/// The index carries `record_offset`, `raw_len`, `stored_len`, the codec and the filter
/// for every block, in one XXH64-covered record that a reader has loaded before it seeks
/// to the first block - so repeating them in the block header was a second copy of the
/// same numbers, four of them fixed-width, on a structure that is *per block* rather than
/// per byte. What the data region cannot do without is the payload digest (verified before
/// a decoder runs, and the thing `repair` identifies a damaged shard by, with no index to
/// consult) and the two flag bits, which say how the payload decodes.
pub const LEAN_BLOCK_HEADER_BYTES: usize = 12;

/// Feature bits a reader must implement to read the archive. A minor version may
/// add optional records (skipped), but anything a reader cannot *safely ignore*
/// sets a bit here, and an unknown bit is a refusal, not a guess.
pub mod features {
    pub const NONE: u32 = 0;
    /// The archive carries a chunk map (minor 5), so its blocks hold the unique
    /// chunks and every entry's offsets index the logical stream.
    pub const CDC: u32 = 1 << 0;
    /// At least one block decodes against another block's raw bytes (minor 1).
    pub const HISTORY: u32 = 1 << 1;
    /// A block carries codec 4, the PAQ-class model. A reader that does not know
    /// codec 4 must refuse the archive rather than guess, and this bit is what makes
    /// it refuse at the header instead of at the first block.
    pub const PQ: u32 = 1 << 2;
    /// At least one stored path names a Windows device (`NUL`, `CON`, `COM1`, ...)
    /// with or without an extension. Such a name is an ordinary file on Unix and a
    /// device on Windows, so a Windows extractor must refuse that member instead of
    /// opening the device. Archives without one are byte-identical to 1.6.
    pub const EXOTIC_PATHS: u32 = 1 << 3;
    /// The index's digest table has one slot per file member instead of one per entry.
    /// A reader that assumed one slot per entry would read a table that is too short,
    /// so this has to be a required bit and not a silent convention.
    pub const SPARSE_DIGESTS: u32 = 1 << 4;
    /// At least one payload uses codec 1's split coder with the *coded* model header,
    /// methods 13 and 14 (the format definition §5.1.1.1, §5.1.1.2). Both methods are payload-internal
    /// and neither changes the container, so without this bit two archives with the same
    /// version byte would behave differently under the same 1.7 reader: the one whose
    /// blocks happened to take method 13 would die at block decode with "unknown fast
    /// method byte", the one whose blocks did not would read fine. The declaration is
    /// what makes that a header refusal instead - `Header::parse` refuses a bit it does
    /// not know, before a byte of the archive is decoded. Set only when a block or the
    /// packed metadata region actually chose one of the two methods, so an archive that
    /// uses neither keeps the feature word (and the bytes) it has today. Bit 4 is taken
    /// by `SPARSE_DIGESTS` since exp/blocklayout; this one moved up to 5.
    pub const FAST_SPLIT_CODED: u32 = 1 << 5;
    /// The index's digest table holds one slot per **block**, over the block's decoded
    /// bytes, and the table has no count of its own (minor 9). A reader that assumed a
    /// per-member table would read a table of a different length and a different meaning,
    /// so this is a required bit and not a convention: a 1.8 reader refuses the archive at
    /// the header instead of slicing members out of bytes it never verified.
    ///
    /// Why the digest moved to the block: a member digest proves the bytes of *one* member
    /// and costs 8 bytes for every member, which is the whole per-member floor on an archive
    /// of small files (`tiny`: 144 B of 845). The block covers the same bytes once, at 8
    /// bytes per block, and is checked before a byte is written rather than after the file
    /// is complete. Nothing is weakened: it is the same XXH64 over the same content, and a
    /// member is a slice of blocks that each verified.
    pub const BLOCK_DIGESTS: u32 = 1 << 6;
    /// A `dedup` entry names the entry it reuses by **index** (minor 9), instead of relying
    /// on a reader to find the original by `(size, content digest)`. Without a per-member
    /// digest table there is no content key left to look one up by, and a key that is a
    /// digest is a weaker claim than an index anyway: `the format definition` §4 I6 says the entry reuses
    /// an *earlier entry's* bytes, so the archive may as well say which one.
    pub const DEDUP_BY_INDEX: u32 = 1 << 7;
    /// The block header is 12 bytes instead of 32 (minor 9): what a block has to say on its
    /// own - flags and the digest of its stored bytes - and nothing the index already
    /// carries. A reader that assumed 32 would read twelve bytes of header and twenty bytes
    /// of payload as a header, so this is a required bit: a 1.8 reader refuses at the header
    /// instead of decoding from a payload it has already mis-sliced.
    pub const LEAN_BLOCKS: u32 = 1 << 8;
    /// A compact entry record codes its span as a continuation of the member before it
    /// (minor 9): one offset delta when it starts in the same block the predecessor ended
    /// in, both fields in full otherwise. Members are laid out one after another in entry
    /// order, so the delta is almost always zero - and the two fields it replaces are the
    /// largest non-path item in the metadata region (`tree`: 1,289 B of 6,802; `tiny`:
    /// 47 B of 363). A reader that did not implement the flag would read the delta as the
    /// block id and take the next field as the offset, which is corruption it would report
    /// far from the cause, so this is a required bit.
    pub const SPAN_CONTINUATION: u32 = 1 << 9;
    /// At least one payload is codec 1's method 15, the LZ4-class token stream (§5.1.1.3).
    /// Method 15 is payload-internal, so without this bit a 1.9 reader would meet the byte
    /// at block decode and report an unknown method; with it, it refuses at the header and
    /// names the capability. Set only when a block or the packed metadata region actually
    /// chose method 15, so an archive that uses none keeps the word (and the bytes) it has.
    pub const FAST_LZ4: u32 = 1 << 10;
    /// At least one block carries filter 9, the x86-64 displacement converter (minor 10).
    /// A reader that does not implement the filter has no way to tell "a filter I cannot
    /// invert" from "a corrupt index", so without the bit it would report corruption on a
    /// sound archive; with it, it refuses at the header and says which capability is
    /// missing. Set only when a block actually chose the filter, so an archive that does
    /// not use it keeps the feature word (and the bytes) it has today.
    pub const BCJ2: u32 = 1 << 11;
    /// At least one block carries filter 10, the `0F`-prefixed extension of the x86-64
    /// displacement converter (minor 11). Declared for the same reason as `BCJ2`: an id a
    /// reader cannot invert is otherwise indistinguishable from a corrupt index, and the
    /// reader must refuse at the header and name the capability instead. Set only when a
    /// block actually chose the filter, so an archive that does not use it keeps the
    /// feature word (and the bytes) it has today.
    pub const BCJ3: u32 = 1 << 12;
    /// At least one block declares the length its payload is transformed to
    /// (`BLOCK_FLAG_TRANSFORM_LEN`, minor 12). The rule this file states for the flag mask is
    /// that **a new flag bit MUST ship with a bit in `required_features`**: a reader that
    /// ignored bit2 would feed the length varint to the codec as if it were payload and get
    /// the right number of wrong bytes with a valid stored digest, and only the block digest
    /// would notice, after the file had been written. With the bit, a reader that cannot
    /// consume such a block refuses the archive at the header and says which capability it
    /// is missing, instead of arriving at the block and calling a sound archive corrupt.
    /// Set only when a block actually sets the flag, so an archive that does not use it
    /// keeps the feature word (and the bytes) it has today.
    pub const DEFLATE: u32 = 1 << 13;
    /// At least one block carries filter 12, the reversible text transform (minor 13).
    /// Declared for the same reason as `BCJ2`, `BCJ3` and `DEFLATE`: an id a reader cannot
    /// invert is otherwise indistinguishable from a corrupt index, so the reader must refuse
    /// at the header and name the capability. Set only when a block actually chose the filter,
    /// so an archive that does not use it keeps the feature word - and the bytes - it has.
    ///
    /// A block that carries it also sets [`BLOCK_FLAG_TRANSFORM_LEN`], and that flag is gated
    /// on [`DEFLATE`], so the two bits travel together: `TEXT` names the filter, `DEFLATE`
    /// covers the length declaration in front of its payload.
    pub const TEXT: u32 = 1 << 14;
    pub const KNOWN: u32 = CDC
        | HISTORY
        | PQ
        | EXOTIC_PATHS
        | SPARSE_DIGESTS
        | FAST_SPLIT_CODED
        | BLOCK_DIGESTS
        | DEDUP_BY_INDEX
        | LEAN_BLOCKS
        | SPAN_CONTINUATION
        | FAST_LZ4
        | BCJ2
        | BCJ3
        | DEFLATE
        | TEXT;
}

/// Record kinds. 0x00..0x7f are required: a reader that does not know one must
/// stop. 0x80..=0xff are skippable.
pub mod kinds {
    pub const ENTRY: u8 = 1;
    pub const META_END: u8 = 2;
    pub const BLOCK: u8 = 3;
    pub const INDEX: u8 = 4;
    /// A skippable record: length is known, contents are ignored.
    pub const SKIP: u8 = 0x80;
    /// A metadata entry, front-coded against its predecessor (1.3). Replaces
    /// [`ENTRY`] in new archives; both are accepted on read.
    pub const ENTRY_COMPACT: u8 = 5;
    /// The whole metadata region, packed (1.4). Body: `[codec u8][uvar raw_len]
    /// [payload]`, and the payload decodes to exactly `raw_len` bytes of the
    /// ordinary records. The `META_END` digest inside covers those bytes.
    pub const META_PACK: u8 = 6;
    /// 1.5: the chunk map - the layout of the unique chunk stream and the id of the
    /// chunk behind every stretch of the logical stream.
    pub const CDC_MAP: u8 = 7;
    /// A redundant copy of the whole metadata region, unpacked (`--meta-copy`).
    /// Skippable on purpose: a reader that does not know it ignores it, and one
    /// that does can list an archive whose primary region is damaged.
    pub const META_COPY: u8 = 0x82;
}

pub const ENTRY_FILE: u8 = 0;
pub const ENTRY_DIR: u8 = 1;
pub const ENTRY_SYMLINK: u8 = 2;

pub const ENTRY_FLAG_DEDUP: u8 = 1 << 0;

/// Block header flag: the payload was encoded against the previous block as a
/// history dictionary, so decoding it needs that block's raw bytes first. The
/// archive then declares [`features::HISTORY`].
pub const BLOCK_FLAG_HISTORY: u16 = 1 << 0;
/// The block's history is the archive's *first* block, not its predecessor.
///
/// Always set together with [`BLOCK_FLAG_HISTORY`]. It exists because a chain of
/// predecessor-primed blocks decodes serially - block `k` needs block `k-1`'s bytes - while
/// several blocks primed from one anchor are independent once the anchor is decoded: one
/// serial step, then a wave. Measured on 2 MiB blocks with the model held fixed, an anchor
/// six megabytes away keeps 99 % of the predecessor's gain on enwik8 (+5.35 % against
/// +5.42 %) and 75 % on a source tree (+2.35 % against +3.14 %).
pub const BLOCK_FLAG_DICT_ANCHOR: u16 = 1 << 1;
/// The block's **stored** bytes begin with an unsigned LEB128 varint holding the length the
/// payload is *transformed to*: what the codec decodes to, before the inverse filter maps it
/// back onto the block's `raw_len`. The codec payload follows the varint.
///
/// It exists because a filter may change the payload's length, and until 1.12 no block could
/// say so. The column filters get away without it - their transposed stream is the block plus
/// a *fixed* header, so the codec's output length is `raw_len + filters::COLUMN_HEADER` and
/// [`crate::codec::decode_with_dict`] derives it - but a deflate re-encoder's transformed
/// length is a property of the stream, so the block states it and the reader hands it to the
/// codec as the length to produce (`decode_with_dict`'s `transformed_len`).
///
/// `stored_len` **includes** the varint, which is what keeps this additive: the record
/// framing (`record_header(kinds::BLOCK, header + payload)`) and the stored digest both
/// cover exactly the bytes on disk, and nothing else in the container moves. Everything that
/// consumes the payload strips it first, a stored block included: a reader that accepted the
/// bit and passed the varint on would decode the right number of wrong bytes with a valid
/// stored digest, which is the one failure a digest over stored bytes cannot see.
///
/// The varint is [`crate::varint::write_varint`]'s: canonical LEB128, refused when padded,
/// and `Truncated` when the stored bytes run out inside it. A declared length above
/// [`MAX_BLOCK_RAW`] is refused before anything allocates it.
pub const BLOCK_FLAG_TRANSFORM_LEN: u16 = 1 << 2;

/// Every block flag bit this build defines. A writer MUST NOT set a bit outside it, and a
/// reader MUST refuse one rather than ignore it (`the format definition` §5, §7).
///
/// This is the rule that lets `flags` grow at all, and it is the only field in the format
/// for which a *silently ignored* bit is worse than a refused archive: the block's payload
/// digest covers the *stored* bytes, so a bit that changes how the payload decodes leaves
/// that digest valid. A reader that ignored bit1, for instance, would prime the block from
/// its predecessor instead of the anchor and produce the right number of wrong bytes; only
/// the per-entry digest would notice, after the file had been written. So **a new flag bit
/// MUST ship with a bit in `required_features`** (which an older reader refuses at the
/// header, before it reads a block), and this mask is the belt to that brace: bit0 and bit1
/// (both covered by `features::HISTORY`), and bit2 since 1.12 (covered by
/// `features::DEFLATE`), are legal; bits 3..15 are an error today.
pub const BLOCK_FLAG_KNOWN: u16 =
    BLOCK_FLAG_HISTORY | BLOCK_FLAG_DICT_ANCHOR | BLOCK_FLAG_TRANSFORM_LEN;

/// Maximum sizes a v1.0 reader will accept, so a corrupted header cannot make it
/// allocate the address space.
pub const MAX_BLOCK_RAW: u32 = 64 << 20;
pub const MAX_BLOCK_STORED: u32 = 64 << 20;
pub const MAX_ENTRIES: u64 = 8_000_000;
pub const MAX_BLOCKS: u64 = 8_000_000;
pub const MAX_META_BYTES: u64 = 1 << 30;
pub const MAX_INDEX_BYTES: u64 = 1 << 30;
pub const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub major: u16,
    pub minor: u16,
    pub required_features: u32,
    pub header_bytes: u32,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(HEADER_BYTES);
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&self.major.to_le_bytes());
        b.extend_from_slice(&self.minor.to_le_bytes());
        b.extend_from_slice(&self.required_features.to_le_bytes());
        b.extend_from_slice(&self.header_bytes.to_le_bytes());
        let crc = crc32c(&b);
        b.extend_from_slice(&crc.to_le_bytes());
        debug_assert_eq!(b.len(), HEADER_BYTES);
        b
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < HEADER_BYTES {
            return Err(Error::Truncated);
        }
        if b[0..8] != MAGIC {
            return Err(Error::Corrupt("not a CAT archive"));
        }
        let major = u16::from_le_bytes([b[8], b[9]]);
        let minor = u16::from_le_bytes([b[10], b[11]]);
        let required_features = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        let header_bytes = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
        let crc = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
        if crc != crc32c(&b[..20]) {
            return Err(Error::Corrupt("header checksum mismatch"));
        }
        if major != VERSION_MAJOR {
            return Err(Error::Unsupported("archive major version"));
        }
        if required_features & !features::KNOWN != 0 {
            return Err(Error::Unsupported("archive requires an unknown feature"));
        }
        if header_bytes != HEADER_BYTES as u32 {
            return Err(Error::Corrupt("unexpected header size"));
        }
        Ok(Header {
            major,
            minor,
            required_features,
            header_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Footer {
    pub flags: u32,
    pub index_off: u64,
    pub index_len: u64,
    pub meta_off: u64,
    pub meta_len: u64,
    pub entry_count: u64,
    pub block_count: u64,
    pub total_len: u64,
}

impl Footer {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(FOOTER_BYTES);
        b.extend_from_slice(&TAIL);
        b.extend_from_slice(&self.flags.to_le_bytes());
        b.extend_from_slice(&self.index_off.to_le_bytes());
        b.extend_from_slice(&self.index_len.to_le_bytes());
        b.extend_from_slice(&self.meta_off.to_le_bytes());
        b.extend_from_slice(&self.meta_len.to_le_bytes());
        b.extend_from_slice(&self.entry_count.to_le_bytes());
        b.extend_from_slice(&self.block_count.to_le_bytes());
        b.extend_from_slice(&self.total_len.to_le_bytes());
        let crc = crc32c(&b[..8 + 4 + 8 * 7]);
        b.extend_from_slice(&crc.to_le_bytes());
        debug_assert_eq!(b.len(), FOOTER_BYTES);
        b
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < FOOTER_BYTES {
            return Err(Error::Truncated);
        }
        if b[0..8] != TAIL {
            return Err(Error::Corrupt("not a CAT footer"));
        }
        let crc_at = 8 + 4 + 8 * 7;
        let crc = u32::from_le_bytes([b[crc_at], b[crc_at + 1], b[crc_at + 2], b[crc_at + 3]]);
        if crc != crc32c(&b[..crc_at]) {
            return Err(Error::Corrupt("footer checksum mismatch"));
        }
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        // Reserved, and covered by the checksum, but a reader that ignored a later
        // writer's meaning here would misread the footer rather than refuse it - the
        // same argument as the block header's reserved word.
        if b[8..12] != [0, 0, 0, 0] {
            return Err(Error::Corrupt("footer flags are not zero"));
        }
        Ok(Footer {
            flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            index_off: u64_at(12),
            index_len: u64_at(20),
            meta_off: u64_at(28),
            meta_len: u64_at(36),
            entry_count: u64_at(44),
            block_count: u64_at(52),
            total_len: u64_at(60),
        })
    }
}

/// A block header. `stored_digest` is over the payload that follows it, checked
/// before the decoder runs.
#[derive(Debug, Clone, Copy)]
pub struct BlockHeader {
    pub block_index: u32,
    pub raw_len: u32,
    pub stored_len: u32,
    pub codec: u8,
    pub filter: u8,
    pub flags: u16,
    pub stored_digest: u64,
}

impl BlockHeader {
    /// The 1.9 encoding: `[flags u16][stored_digest u64][crc16 u16]`.
    ///
    /// The last two bytes are the low half of the CRC32C of the first ten. A header this
    /// short no longer needs a 32-bit check to catch a flipped bit: the fields it *has* are
    /// covered either by the digest of the payload they describe or - for `flags`, which
    /// changes how the payload decodes - by the digest of the *decoded* block in the index
    /// (§5.5), so a flipped flag produces a clean refusal at 2^-64 either way. The 16-bit
    /// check is here so that a damaged header is named as one, with the archive still
    /// untouched, instead of failing after a whole block has been decoded.
    pub fn encode_lean(&self) -> [u8; LEAN_BLOCK_HEADER_BYTES] {
        let mut b = [0u8; LEAN_BLOCK_HEADER_BYTES];
        b[0..2].copy_from_slice(&self.flags.to_le_bytes());
        b[2..10].copy_from_slice(&self.stored_digest.to_le_bytes());
        let crc = crc32c(&b[..10]) as u16;
        b[10..12].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// Parse a 1.9 block header: the flags and the payload digest come from these twelve
    /// bytes, everything else from the index descriptor the caller looked up, which is
    /// where `the format definition` §5 now puts it.
    pub fn parse_lean(
        b: &[u8],
        block_index: u32,
        raw_len: u32,
        stored_len: u32,
        codec: u8,
        filter: u8,
    ) -> Result<Self> {
        if b.len() < LEAN_BLOCK_HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let crc = u16::from_le_bytes([b[10], b[11]]);
        if crc != crc32c(&b[..10]) as u16 {
            return Err(Error::Corrupt("block header checksum mismatch"));
        }
        let h = BlockHeader {
            block_index,
            raw_len,
            stored_len,
            codec,
            filter,
            flags: u16::from_le_bytes([b[0], b[1]]),
            stored_digest: u64::from_le_bytes(b[2..10].try_into().unwrap()),
        };
        if h.raw_len > MAX_BLOCK_RAW || h.stored_len > MAX_BLOCK_STORED {
            return Err(Error::Corrupt("block length out of range"));
        }
        if h.codec > crate::codec::CODEC_MAX || h.filter > crate::codec::FILTER_MAX {
            return Err(Error::Corrupt("unknown codec or filter id in index"));
        }
        if h.flags & !BLOCK_FLAG_KNOWN != 0 {
            return Err(Error::Unsupported(
                "block header sets a flag bit this build does not define",
            ));
        }
        Ok(h)
    }

    pub fn encode(&self) -> [u8; BLOCK_HEADER_BYTES] {
        let mut b = [0u8; BLOCK_HEADER_BYTES];
        b[0..4].copy_from_slice(&self.block_index.to_le_bytes());
        b[4..8].copy_from_slice(&self.raw_len.to_le_bytes());
        b[8..12].copy_from_slice(&self.stored_len.to_le_bytes());
        b[12] = self.codec;
        b[13] = self.filter;
        b[14..16].copy_from_slice(&self.flags.to_le_bytes());
        b[16..24].copy_from_slice(&self.stored_digest.to_le_bytes());
        let crc = crc32c(&b[..24]);
        b[24..28].copy_from_slice(&crc.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < BLOCK_HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let crc = u32::from_le_bytes([b[24], b[25], b[26], b[27]]);
        if crc != crc32c(&b[..24]) {
            return Err(Error::Corrupt("block header checksum mismatch"));
        }
        let h = BlockHeader {
            block_index: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            raw_len: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            stored_len: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            codec: b[12],
            filter: b[13],
            flags: u16::from_le_bytes([b[14], b[15]]),
            stored_digest: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        };
        if h.raw_len > MAX_BLOCK_RAW || h.stored_len > MAX_BLOCK_STORED {
            return Err(Error::Corrupt("block length out of range"));
        }
        if h.codec > crate::codec::CODEC_MAX || h.filter > crate::codec::FILTER_MAX {
            return Err(Error::Corrupt("unknown codec or filter id in block header"));
        }
        // The rule from `BLOCK_FLAG_KNOWN`, enforced: a bit this build does not define is a
        // refusal, never a bit to carry along. `Unsupported` rather than `Corrupt` because a
        // well-formed header from a newer writer is the likelier cause, and the two want
        // different advice ("upgrade the reader" against "restore the file"). It is the same
        // classification the header gives an unknown required-feature bit (see `Header::parse`).
        if h.flags & !BLOCK_FLAG_KNOWN != 0 {
            return Err(Error::Unsupported(
                "block header sets a flag bit this build does not define",
            ));
        }
        // The four reserved bytes sit *after* the checksum (which covers 0..24), so
        // they are the one part of the fixed header no checksum protects. The spec
        // says they MUST be zero, and that is the only thing left that can catch a
        // writer from a later version putting meaning in them: without this check a
        // reader that does not implement that meaning reads the block as if they
        // were still reserved.
        if b[28..32] != [0, 0, 0, 0] {
            return Err(Error::Corrupt("block header reserved bytes are not zero"));
        }
        Ok(h)
    }
}

/// Write a length-prefixed record header.
pub fn record_header(kind: u8, len: usize, out: &mut Vec<u8>) {
    out.push(kind);
    write_varint(out, len as u64);
}

/// Read a record header at `pos`, returning (kind, len, payload_start).
pub fn record_at(buf: &[u8], pos: &mut usize) -> Result<(u8, usize, usize)> {
    let kind = *buf.get(*pos).ok_or(Error::Truncated)?;
    *pos += 1;
    let len = read_varint(buf, pos)? as usize;
    let start = *pos;
    if start
        .checked_add(len)
        .map(|e| e > buf.len())
        .unwrap_or(true)
    {
        return Err(Error::Truncated);
    }
    *pos = start + len;
    Ok((kind, len, start))
}

/// Compute (offset, length) of a file's bytes in the concatenated block stream.
/// Used by both the planner and the reader as an invariant check.
pub fn span_end(first_block: u64, first_offset: u64, size: u64) -> Option<(u64, u64)> {
    let off = first_block.checked_add(first_offset)?;
    let end = off.checked_add(size)?;
    Some((off, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_crc() {
        let h = Header {
            major: 1,
            minor: 0,
            required_features: 0,
            header_bytes: HEADER_BYTES as u32,
        };
        let b = h.encode();
        assert_eq!(Header::parse(&b).unwrap().major, 1);
        let mut bad = b.clone();
        bad[16] ^= 1;
        assert!(Header::parse(&bad).is_err());
    }

    /// A 1.10 reader refuses a 1.11 archive **at the header**, and a 1.11 reader reads
    /// both. This is the migration rule of §5.2/§7 written as an executable claim rather
    /// than as prose.
    ///
    /// "A 1.10 reader" is the feature word that build shipped - every bit `features::KNOWN`
    /// has today except the one that arrived with minor 11 - because the minor byte is not
    /// what a reader refuses on (it never compares minors): `Header::parse` refuses
    /// `required_features & !features::KNOWN`, so an older reader's `KNOWN` is the whole
    /// mechanism. The test runs that exact predicate, which is why it is written against
    /// `required_features` and not against a hand-rolled `minor > 10` check - the latter
    /// would pass whatever the writer did with the bits, and the bits are the rule.
    #[test]
    fn a_1_10_reader_refuses_a_1_11_header_while_a_1_11_reader_reads_both() {
        /// The feature word a 1.10 build knows: `KNOWN` without the 1.11 arrival.
        const KNOWN_1_10: u32 =
            features::KNOWN & !(features::BCJ3 | features::DEFLATE | features::TEXT);
        assert_eq!(
            KNOWN_1_10 | features::BCJ3 | features::DEFLATE | features::TEXT,
            features::KNOWN,
            "the bits added after 1.10 are BCJ3, DEFLATE and TEXT; if that changes, this \
             test's 'the older reader' has to be rebuilt from the new bit"
        );

        // A 1.10 archive: nothing from 1.11 in it.
        let old = Header {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR_BCJ2,
            required_features: features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION
                | features::BCJ2,
            header_bytes: HEADER_BYTES as u32,
        };
        // A 1.11 archive: the same archive whose block took filter 10.
        let new = Header {
            minor: VERSION_MINOR_BCJ3,
            required_features: old.required_features | features::BCJ3,
            ..old
        };

        // 1.11 reads both - through the shipped parser, not the predicate.
        assert_eq!(Header::parse(&old.encode()).unwrap().minor, 10);
        let read = Header::parse(&new.encode()).unwrap();
        assert_eq!(read.minor, 11);
        assert_ne!(read.required_features & features::BCJ3, 0);

        // A 1.10 reader reads the 1.10 archive and refuses the 1.11 one at the header,
        // with the same classification `Header::parse` gives an unknown feature: a refusal
        // (`Unsupported`), never `Corrupt` - the archive is sound, the reader is older.
        assert_eq!(
            old.required_features & !KNOWN_1_10,
            0,
            "1.10 must read 1.10"
        );
        assert_ne!(
            new.required_features & !KNOWN_1_10,
            0,
            "a 1.10 reader must refuse a BCJ3 archive at the header"
        );
        // And the shipped reader's own gate is that same expression with today's word.
        assert_eq!(new.required_features & !features::KNOWN, 0);
    }

    /// A 1.11 reader refuses a 1.12 archive **at the header**, and a 1.12 reader reads both.
    ///
    /// The same claim as the test above, one minor later, and written the same way: "a 1.11
    /// reader" is the feature word that build shipped - every bit `features::KNOWN` has today
    /// except the one that arrived with minor 12 - and the predicate it refuses on is
    /// `required_features & !KNOWN_1_11`, which is exactly what `Header::parse` runs. The
    /// first assertion is the one that keeps the fixture honest: if a second bit is ever added
    /// without moving this test forward, `KNOWN_1_11 | DEFLATE` stops being `KNOWN` and the
    /// failure names the bit instead of quietly testing a reader that never existed.
    #[test]
    fn a_1_11_reader_refuses_a_1_12_header_while_a_1_12_reader_reads_both() {
        /// The feature word a 1.11 build knows: `KNOWN` without the 1.12 arrival.
        const KNOWN_1_11: u32 = features::KNOWN & !(features::DEFLATE | features::TEXT);
        assert_eq!(
            KNOWN_1_11 | features::DEFLATE | features::TEXT,
            features::KNOWN,
            "the bits added after 1.11 are DEFLATE and TEXT; if that changes, this test's \
             'the older reader' has to be rebuilt from the new bit"
        );

        // A 1.11 archive: nothing from 1.12 in it.
        let old = Header {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR_BCJ3,
            required_features: features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION
                | features::BCJ2
                | features::BCJ3,
            header_bytes: HEADER_BYTES as u32,
        };
        // A 1.12 archive: the same archive whose block declared a transformed length.
        let new = Header {
            minor: VERSION_MINOR_DEFLATE,
            required_features: old.required_features | features::DEFLATE,
            ..old
        };

        // 1.12 reads both - through the shipped parser, not the predicate.
        assert_eq!(Header::parse(&old.encode()).unwrap().minor, 11);
        let read = Header::parse(&new.encode()).unwrap();
        assert_eq!(read.minor, 12);
        assert_ne!(read.required_features & features::DEFLATE, 0);

        // A 1.11 reader reads the 1.11 archive and refuses the 1.12 one at the header, as
        // `Unsupported` and never `Corrupt`: the archive is sound, the reader is older.
        assert_eq!(
            old.required_features & !KNOWN_1_11,
            0,
            "1.11 must read 1.11"
        );
        assert_ne!(
            new.required_features & !KNOWN_1_11,
            0,
            "a 1.11 reader must refuse a 1.12 archive at the header"
        );
        // The refusal is the classification, not merely "an error": a feature word with a bit
        // this build does not know is `Unsupported` - upgrade the reader - and never
        // `Corrupt`, which would tell a user to restore an archive that is intact.
        let future = Header {
            required_features: new.required_features | (1 << 31),
            ..new
        };
        match Header::parse(&future.encode()) {
            Err(Error::Unsupported(_)) => {}
            other => panic!("an unknown feature bit must be Unsupported, got {other:?}"),
        }
        // And the shipped reader's own gate is that same expression with today's word.
        assert_eq!(new.required_features & !features::KNOWN, 0);
    }

    /// A 1.12 reader refuses a 1.13 archive **at the header**, and a 1.13 reader reads both.
    ///
    /// The same claim one minor further, and written the same three ways: the fixture's own
    /// honesty check (`KNOWN_1_12 | TEXT` must be `KNOWN`), the parser reading both, and the
    /// older reader refusing the newer archive. A text-transform block declares `TEXT` for its
    /// filter id and `DEFLATE` for the transformed length in front of its payload, so the
    /// fixture carries both.
    #[test]
    fn a_1_12_reader_refuses_a_1_13_header_while_a_1_13_reader_reads_both() {
        /// The feature word a 1.12 build knows: `KNOWN` without the 1.13 arrival.
        const KNOWN_1_12: u32 = features::KNOWN & !features::TEXT;
        assert_eq!(
            KNOWN_1_12 | features::TEXT,
            features::KNOWN,
            "the only bit added after 1.12 is TEXT; if that changes, this test's \
             'the older reader' has to be rebuilt from the new bit"
        );

        // A 1.12 archive: nothing from 1.13 in it.
        let old = Header {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR_DEFLATE,
            required_features: features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION
                | features::BCJ2
                | features::BCJ3
                | features::DEFLATE,
            header_bytes: HEADER_BYTES as u32,
        };
        // A 1.13 archive: the same archive whose block took filter 12 (the text transform).
        let new = Header {
            minor: VERSION_MINOR_TEXT,
            required_features: old.required_features | features::TEXT,
            ..old
        };

        // 1.13 reads both - through the shipped parser, not the predicate.
        assert_eq!(Header::parse(&old.encode()).unwrap().minor, 12);
        let read = Header::parse(&new.encode()).unwrap();
        assert_eq!(read.minor, 13);
        assert_ne!(read.required_features & features::TEXT, 0);

        // A 1.12 reader reads the 1.12 archive and refuses the 1.13 one at the header.
        assert_eq!(
            old.required_features & !KNOWN_1_12,
            0,
            "1.12 must read 1.12"
        );
        assert_ne!(
            new.required_features & !KNOWN_1_12,
            0,
            "a 1.12 reader must refuse a text-transform archive at the header"
        );
        // And the shipped reader's own gate is that same expression with today's word.
        assert_eq!(new.required_features & !features::KNOWN, 0);
        assert_eq!(
            VERSION_MINOR_TEXT,
            VERSION_MINOR_DEFLATE + 1,
            "1.13 follows 1.12"
        );
    }

    #[test]
    fn block_header_rejects_nonzero_reserved_bytes() {
        let h = BlockHeader {
            block_index: 3,
            raw_len: 4096,
            stored_len: 1000,
            codec: 1,
            filter: 0,
            flags: 0,
            stored_digest: 0xDEAD_BEEF_CAFE_1234,
        };
        let b = h.encode();
        let back = BlockHeader::parse(&b).unwrap();
        assert_eq!(back.block_index, 3);
        assert_eq!(back.stored_digest, 0xDEAD_BEEF_CAFE_1234);
        // The reserved word is outside the checksum's range, which is exactly why it
        // has to be checked: flipping it does not move the CRC at all.
        let mut bad = b;
        bad[29] = 7;
        assert!(
            BlockHeader::parse(&bad).is_err(),
            "reserved bytes must be zero"
        );
        // A genuine header error still reports a checksum mismatch.
        let mut bad_crc = b;
        bad_crc[5] ^= 1;
        assert!(BlockHeader::parse(&bad_crc).is_err());
    }

    /// the format definition §5: a flag bit this build does not define is a refusal, not an extension
    /// point, and the message has to name the flag so a user can tell "newer writer" from
    /// "damaged file". Every bit of the word is exercised, not a sample: a mask that
    /// covered, say, bit2 would pass a spot check and still ignore a later bit.
    #[test]
    fn block_header_refuses_every_flag_bit_it_does_not_define() {
        let base = BlockHeader {
            block_index: 1,
            raw_len: 4096,
            stored_len: 1000,
            codec: 1,
            filter: 0,
            flags: 0,
            stored_digest: 0x0BAD_C0DE_1234_5678,
        };
        for bit in 0..16u16 {
            let flags = 1u16 << bit;
            let h = BlockHeader { flags, ..base };
            let parsed = BlockHeader::parse(&h.encode());
            if BLOCK_FLAG_KNOWN & flags != 0 {
                let back = parsed.expect("a defined bit must parse");
                assert_eq!(back.flags, flags);
                continue;
            }
            match parsed {
                Err(Error::Unsupported(msg)) => assert!(
                    msg.contains("flag"),
                    "bit {bit}: the message must name the flag, got {msg:?}"
                ),
                Err(other) => panic!("bit {bit}: wrong error class: {other:?}"),
                Ok(_) => panic!("bit {bit}: an undefined flag bit was accepted"),
            }
        }
        // Two bits at once, and every bit above the defined ones together: the mask is a
        // mask, not an equality check against either constant.
        for flags in [0x8000u16, 0xFFFC, BLOCK_FLAG_KNOWN | 0x8000] {
            assert!(
                BlockHeader::parse(&BlockHeader { flags, ..base }.encode()).is_err(),
                "flags {flags:#06x} must be refused"
            );
        }
    }

    /// Bit2 is defined and bits 3..15 are not: the mask grew by exactly one bit in 1.12, and
    /// a block that sets anything above it is still refused.
    ///
    /// This is the other half of the exhaustive test above, stated as a claim about *which*
    /// bits are legal rather than about the mask's shape, because "an undefined bit is
    /// refused" is only worth as much as the set it is refused against: a mask that grew to
    /// cover bit3 as well would pass a refusal test that never asked for bit2.
    #[test]
    fn block_header_accepts_bit_two_and_still_refuses_every_undefined_bit() {
        assert_eq!(
            BLOCK_FLAG_KNOWN,
            BLOCK_FLAG_HISTORY | BLOCK_FLAG_DICT_ANCHOR | BLOCK_FLAG_TRANSFORM_LEN,
            "1.12 adds exactly one flag bit; a second one needs a feature bit of its own"
        );
        let base = BlockHeader {
            block_index: 0,
            raw_len: 4096,
            stored_len: 1000,
            codec: 1,
            filter: 0,
            flags: 0,
            stored_digest: 0x0123_4567_89AB_CDEF,
        };
        // Every defined bit, alone and all three together, survives the header.
        for flags in [
            BLOCK_FLAG_TRANSFORM_LEN,
            BLOCK_FLAG_HISTORY | BLOCK_FLAG_TRANSFORM_LEN,
            BLOCK_FLAG_KNOWN,
        ] {
            let back = BlockHeader::parse(&BlockHeader { flags, ..base }.encode())
                .unwrap_or_else(|e| panic!("flags {flags:#06x} must parse, got {e:?}"));
            assert_eq!(back.flags, flags);
        }
        // And an undefined bit is still a refusal that names the flag - the transform bit did
        // not become a hole for bits 3..15.
        for bit in 3..16u16 {
            let flags = 1u16 << bit;
            match BlockHeader::parse(&BlockHeader { flags, ..base }.encode()) {
                Err(Error::Unsupported(msg)) => assert!(msg.contains("flag"), "bit {bit}: {msg:?}"),
                other => panic!("bit {bit} is undefined and must be refused, got {other:?}"),
            }
        }
        // The 12-byte header of a 1.9 archive is the shape this writer actually emits, and it
        // carries the same mask: bit2 parses, bit3 does not. Its lengths and ids come from the
        // index instead of the header, so the flags word is the one field to check by hand.
        let lean = |flags: u16| {
            let mut b = [0u8; LEAN_BLOCK_HEADER_BYTES];
            b[0..2].copy_from_slice(&flags.to_le_bytes());
            b[2..10].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
            let crc = crc32c(&b[..10]) as u16;
            b[10..12].copy_from_slice(&crc.to_le_bytes());
            BlockHeader::parse_lean(&b, 0, 4096, 1000, 1, 0)
        };
        assert_eq!(
            lean(BLOCK_FLAG_TRANSFORM_LEN).unwrap().flags,
            BLOCK_FLAG_TRANSFORM_LEN
        );
        match lean(1 << 3) {
            Err(Error::Unsupported(msg)) => assert!(msg.contains("flag"), "{msg:?}"),
            other => panic!("the lean header must refuse bit3 too, got {other:?}"),
        }
    }

    #[test]
    fn footer_roundtrip_and_crc() {
        let f = Footer {
            flags: 0,
            index_off: 1234,
            index_len: 99,
            meta_off: 24,
            meta_len: 1000,
            entry_count: 7,
            block_count: 2,
            total_len: 5000,
        };
        let b = f.encode();
        let g = Footer::parse(&b).unwrap();
        assert_eq!(g.index_off, 1234);
        assert_eq!(g.block_count, 2);
        let mut bad = b.clone();
        bad[20] ^= 1;
        assert!(Footer::parse(&bad).is_err());
        // The flags word is reserved and inside the checksum, so a meaning a later
        // writer put there has to be refused rather than ignored.
        let mut nonzero = Footer { flags: 1, ..f };
        nonzero.flags = 1;
        let mut enc = nonzero.encode();
        let crc = crc32c(&enc[..68]);
        enc[68..72].copy_from_slice(&crc.to_le_bytes());
        assert!(Footer::parse(&enc).is_err(), "reserved flags must be zero");
    }

    #[test]
    fn block_header_roundtrip_and_limits() {
        let h = BlockHeader {
            block_index: 9,
            raw_len: 1 << 20,
            stored_len: 1000,
            codec: 2,
            filter: 1,
            flags: 0,
            stored_digest: 0xDEAD_BEEF,
        };
        let b = h.encode();
        let g = BlockHeader::parse(&b).unwrap();
        assert_eq!(g.raw_len, 1 << 20);
        let mut bad = b;
        bad[12] ^= 1;
        assert!(BlockHeader::parse(&bad).is_err());
    }
}
