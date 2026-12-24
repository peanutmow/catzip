// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The index: where every block is, and what every entry hashes to.
//!
//! It is the only structure a reader needs to locate data, so it is written last,
//! checksummed as one unit, and bounded on read. A reader that cannot read the
//! index cannot extract anything, which is the intended failure mode.

use crate::archive::format::{MAX_BLOCKS, MAX_INDEX_BYTES};
use crate::error::{Error, Result};
use crate::varint::{read_varint, write_varint};
use crate::xxh64::xxh64;

#[derive(Debug, Clone, Copy)]
pub struct BlockDesc {
    /// Absolute file offset of the 32-byte block header.
    pub record_offset: u64,
    pub raw_len: u32,
    pub stored_len: u32,
    pub codec: u8,
    pub filter: u8,
}

/// What the index's digest table holds, which is a property of the *archive's* version and
/// therefore travels beside the bytes rather than inside them (`the format definition` §5.5).
///
/// The table is the one part of the index that is not compressible and not derivable, so its
/// shape is also the biggest per-member cost in a small archive: eight bytes for every entry
/// (1.0-1.7), for every file member (1.8), or for every block (1.9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DigestLayout {
    /// 1.0-1.7: one slot per entry, directories and symlinks included, `digest_count` first.
    #[default]
    Dense,
    /// 1.8: one slot per **file** member, `digest_count` first.
    Sparse,
    /// 1.9: one slot per **block**, over the block's *decoded* bytes, and the count is
    /// `block_count` - so the table has no length field of its own.
    PerBlock,
}

#[derive(Debug, Clone, Default)]
pub struct Index {
    pub blocks: Vec<BlockDesc>,
    /// The digest table, in the layout `layout` names: one slot per entry, per file member,
    /// or per block.
    pub digests: Vec<u64>,
    pub layout: DigestLayout,
}

impl Index {
    /// The digest of block `i`'s decoded bytes, when this archive carries them.
    ///
    /// `None` for 1.0-1.8 archives, which carry content digests per member instead: their
    /// members are checked after the bytes are written (see `reader::Archive::extract`),
    /// where a 1.9 archive is checked before.
    pub fn block_digest(&self, i: usize) -> Option<u64> {
        match self.layout {
            DigestLayout::PerBlock => self.digests.get(i).copied(),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.blocks.len() * 8 + self.digests.len() * 8 + 16);
        write_varint(&mut b, self.blocks.len() as u64);
        for d in &self.blocks {
            write_varint(&mut b, d.record_offset);
            write_varint(&mut b, d.raw_len as u64);
            write_varint(&mut b, d.stored_len as u64);
            b.push(d.codec);
            b.push(d.filter);
        }
        // A per-block table is exactly as long as the block list, so it carries no count:
        // one varint less, and one fewer thing a reader has to check against the rest.
        if self.layout != DigestLayout::PerBlock {
            write_varint(&mut b, self.digests.len() as u64);
        }
        for d in &self.digests {
            b.extend_from_slice(&d.to_le_bytes());
        }
        let sum = xxh64(&b);
        b.extend_from_slice(&sum.to_le_bytes());
        b
    }

    pub fn decode(buf: &[u8], layout: DigestLayout) -> Result<Self> {
        if buf.len() > MAX_INDEX_BYTES as usize {
            return Err(Error::Corrupt("index too large"));
        }
        if buf.len() < 8 {
            return Err(Error::Truncated);
        }
        let (body, tail) = buf.split_at(buf.len() - 8);
        let want = u64::from_le_bytes(tail.try_into().unwrap());
        if xxh64(body) != want {
            return Err(Error::Corrupt("index checksum mismatch"));
        }
        let mut p = 0usize;
        let nblocks = read_varint(body, &mut p)?;
        if nblocks > MAX_BLOCKS {
            return Err(Error::Corrupt("index declares too many blocks"));
        }
        let mut blocks = Vec::with_capacity(nblocks.min(1 << 20) as usize);
        for _ in 0..nblocks {
            let record_offset = read_varint(body, &mut p)?;
            let raw_len = read_varint(body, &mut p)?;
            let stored_len = read_varint(body, &mut p)?;
            let codec = *body.get(p).ok_or(Error::Truncated)?;
            p += 1;
            let filter = *body.get(p).ok_or(Error::Truncated)?;
            p += 1;
            if raw_len > crate::archive::format::MAX_BLOCK_RAW as u64
                || stored_len > crate::archive::format::MAX_BLOCK_STORED as u64
            {
                return Err(Error::Corrupt("block length out of range in index"));
            }
            // An id is frozen, so anything above this build's maximum is damage.
            // `catzip info` indexes an array by `codec` and panicked on a crafted one.
            if codec > crate::codec::CODEC_MAX || filter > crate::codec::FILTER_MAX {
                return Err(Error::Corrupt("unknown codec or filter id in index"));
            }
            blocks.push(BlockDesc {
                record_offset,
                raw_len: raw_len as u32,
                stored_len: stored_len as u32,
                codec,
                filter,
            });
        }
        if layout == DigestLayout::PerBlock {
            // The table is exactly one slot per block and the count is not carried, so the
            // payload's length is the only thing that says how long it is - and a table of
            // the wrong length is a refusal, never a table read one slot off (`the format definition`
            // §5.5). The two shapes a broken or hostile writer produces are named apart:
            // a short table leaves a *named block* without a digest, which is why the
            // refusal says which one, and a long one names no block because none is
            // affected.
            let tail = body.len() - p;
            let need = (nblocks as usize).checked_mul(8).ok_or(Error::Truncated)?;
            if tail != need {
                if tail < need {
                    return Err(Error::Block {
                        index: (tail / 8) as u64,
                        what: "the index's digest table has no slot for this block",
                    });
                }
                return Err(Error::Corrupt(
                    "the index's digest table is longer than the block count",
                ));
            }
            let mut digests = Vec::with_capacity(nblocks as usize);
            for _ in 0..nblocks {
                digests.push(u64::from_le_bytes(body[p..p + 8].try_into().unwrap()));
                p += 8;
            }
            return Ok(Index {
                blocks,
                digests,
                layout,
            });
        }
        let ndig = read_varint(body, &mut p)?;
        if ndig > MAX_BLOCKS * 4 {
            return Err(Error::Corrupt("index declares too many digests"));
        }
        let need = (ndig as usize).checked_mul(8).ok_or(Error::Truncated)?;
        if p + need != body.len() {
            return Err(Error::Corrupt("index digest table length mismatch"));
        }
        let mut digests = Vec::with_capacity(ndig as usize);
        for _ in 0..ndig {
            digests.push(u64::from_le_bytes(body[p..p + 8].try_into().unwrap()));
            p += 8;
        }
        Ok(Index {
            blocks,
            digests,
            layout,
        })
    }

    /// Prefix sums of raw block lengths: byte position of block `i` in the
    /// concatenated stream.
    pub fn block_starts(&self) -> Vec<u64> {
        let mut out = Vec::with_capacity(self.blocks.len() + 1);
        let mut acc = 0u64;
        for b in &self.blocks {
            out.push(acc);
            acc += b.raw_len as u64;
        }
        out.push(acc);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_crc() {
        let idx = Index {
            blocks: vec![
                BlockDesc {
                    record_offset: 100,
                    raw_len: 4096,
                    stored_len: 1000,
                    codec: 2,
                    filter: 0,
                },
                BlockDesc {
                    record_offset: 2000,
                    raw_len: 512,
                    stored_len: 500,
                    codec: 1,
                    filter: 1,
                },
            ],
            digests: vec![1, 2, 3],
            layout: DigestLayout::Sparse,
        };
        let b = idx.encode();
        let d = Index::decode(&b, DigestLayout::Sparse).unwrap();
        assert_eq!(d.blocks.len(), 2);
        assert_eq!(d.blocks[1].record_offset, 2000);
        assert_eq!(d.digests, vec![1, 2, 3]);
        let mut bad = b;
        bad[3] ^= 1;
        assert!(Index::decode(&bad, DigestLayout::Sparse).is_err());
    }

    /// 1.9: the table is one slot per block and carries no count, so the payload length
    /// says how long it is. A table that is short, long, or read under the wrong layout is
    /// a refusal rather than a table read one slot off.
    #[test]
    fn a_per_block_table_is_implied_by_the_block_count() {
        let idx = Index {
            blocks: vec![
                BlockDesc {
                    record_offset: 30,
                    raw_len: 4096,
                    stored_len: 1000,
                    codec: 2,
                    filter: 0,
                },
                BlockDesc {
                    record_offset: 5000,
                    raw_len: 4096,
                    stored_len: 900,
                    codec: 2,
                    filter: 0,
                },
            ],
            digests: vec![0xAA, 0xBB],
            layout: DigestLayout::PerBlock,
        };
        let b = idx.encode();
        let d = Index::decode(&b, DigestLayout::PerBlock).unwrap();
        assert_eq!(d.digests, vec![0xAA, 0xBB]);
        assert_eq!(d.block_digest(1), Some(0xBB));
        assert_eq!(d.block_digest(2), None);
        // Read as a per-member table the same bytes are a different thing entirely: the
        // first eight digest bytes would become a count. Either way it is refused.
        assert!(Index::decode(&b, DigestLayout::Sparse).is_err());
        let mut short = b.clone();
        short.truncate(b.len() - 9);
        assert!(Index::decode(&short, DigestLayout::PerBlock).is_err());
        // A 1.0-1.8 table read as a per-block one is refused on length, not just misread.
        let dense = Index {
            layout: DigestLayout::Sparse,
            ..idx
        };
        let db = dense.encode();
        assert!(Index::decode(&db, DigestLayout::PerBlock).is_err());
    }

    #[test]
    fn starts_are_prefix_sums() {
        let idx = Index {
            blocks: vec![
                BlockDesc {
                    record_offset: 0,
                    raw_len: 10,
                    stored_len: 5,
                    codec: 0,
                    filter: 0,
                },
                BlockDesc {
                    record_offset: 9,
                    raw_len: 20,
                    stored_len: 9,
                    codec: 0,
                    filter: 0,
                },
            ],
            digests: vec![],
            layout: DigestLayout::Dense,
        };
        assert_eq!(idx.block_starts(), vec![0, 10, 30]);
    }
}
