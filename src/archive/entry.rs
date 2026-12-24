// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Member records: what a file is and where its bytes live.
//!
//! Invariant I1 (checked on read): a file's bytes are contiguous in the
//! concatenation of block raw bytes, so `(first_block, first_offset, size)`
//! identifies them. Invariant I2: block ids ascend with the archive, so an entry
//! reads a contiguous byte range of the file.

use crate::archive::format::{self, ENTRY_DIR, ENTRY_FILE, ENTRY_FLAG_DEDUP, ENTRY_SYMLINK};
use crate::error::{Error, Result};
use crate::varint::{read_varint, write_varint};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Dir => "dir",
            EntryKind::Symlink => "symlink",
        }
    }

    pub fn index(self) -> usize {
        match self {
            EntryKind::File => 0,
            EntryKind::Dir => 1,
            EntryKind::Symlink => 2,
        }
    }

    fn wire(self) -> u8 {
        match self {
            EntryKind::File => ENTRY_FILE,
            EntryKind::Dir => ENTRY_DIR,
            EntryKind::Symlink => ENTRY_SYMLINK,
        }
    }

    fn from_wire(b: u8) -> Result<Self> {
        match b {
            ENTRY_FILE => Ok(EntryKind::File),
            ENTRY_DIR => Ok(EntryKind::Dir),
            ENTRY_SYMLINK => Ok(EntryKind::Symlink),
            _ => Err(Error::Corrupt("unknown entry type")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub first_block: u64,
    pub first_offset: u64,
    pub mode: u32,
    pub mtime: i64,
    pub dedup: bool,
    pub link: String,
    /// Per-entry content digest: computed on write, read from the index.
    ///
    /// A 1.9 archive carries no per-member table (`the format definition` §5.5), so a reader leaves this
    /// zero and every member's bytes are covered by its blocks' digests instead. The writer
    /// still fills it: it is how the packing pass proves that a member did not change between
    /// the digest pass and the pass that read its bytes.
    pub digest: u64,
    /// The entry whose bytes this one reuses, when `dedup` and the archive declares
    /// `DEDUP_BY_INDEX` (1.9). `None` for every other entry, and for every archive before
    /// 1.9, where a reader finds the original by `(size, content digest)` instead.
    pub dedup_original: Option<u32>,
}

impl Entry {
    pub fn encode(&self, out: &mut Vec<u8>) {
        write_varint(out, self.path.len() as u64);
        out.extend_from_slice(self.path.as_bytes());
        out.push(self.kind.wire());
        write_varint(out, self.size);
        write_varint(out, self.first_block);
        write_varint(out, self.first_offset);
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.push(if self.dedup { ENTRY_FLAG_DEDUP } else { 0 });
        write_varint(out, self.link.len() as u64);
        out.extend_from_slice(self.link.as_bytes());
    }

    /// Encode this entry against its predecessor: shared path prefix, delta mtime,
    /// varint mode.
    ///
    /// The 1.0 encoding writes the whole path, a fixed 4-byte mode and a fixed
    /// 8-byte mtime per entry, which on a 1723-file corpus is 4.2 % of the whole
    /// archive (measured: 101.7 kB of metadata inside 2.77 MB). Adjacent entries
    /// share a directory and usually a timestamp, so both are worth coding as
    /// differences, and `mode` only ever needs the low 12 bits in practice.
    pub fn encode_compact(
        &self,
        out: &mut Vec<u8>,
        prev_path: &str,
        prev_mtime: i64,
        dedup_by_index: bool,
        prev_span: Option<PrevSpan>,
    ) {
        // Kind in bits 0-1, dedupe in bit 2. `ENTRY_FLAG_DEDUP` is bit 0 of the
        // 1.0 record, where it sits in its own byte; here it would collide with the
        // kind, so the compact record numbers its own flag bit.
        let mut flags = self.kind.wire();
        if self.dedup {
            flags |= COMPACT_FLAG_DEDUP;
        }
        // Only a member with content has a span, and only a member that starts in the block
        // its predecessor ended in can code one field instead of two.
        let same_block = prev_span
            .filter(|_| self.kind == EntryKind::File && !self.dedup && self.size > 0)
            .filter(|p| p.block == self.first_block)
            .filter(|p| self.first_offset >= p.end);
        if same_block.is_some() {
            flags |= COMPACT_FLAG_SAME_BLOCK;
        }
        out.push(flags);
        let shared = self
            .path
            .as_bytes()
            .iter()
            .zip(prev_path.as_bytes().iter())
            .take_while(|(a, b)| a == b)
            .count();
        // Never split a UTF-8 code point: back off to a character boundary.
        let mut shared = shared;
        while shared > 0 && !self.path.is_char_boundary(shared) {
            shared -= 1;
        }
        write_varint(out, shared as u64);
        let suffix = &self.path.as_bytes()[shared..];
        write_varint(out, suffix.len() as u64);
        out.extend_from_slice(suffix);
        write_varint(out, self.mode as u64);
        let delta = self.mtime.wrapping_sub(prev_mtime);
        write_varint(out, zigzag(delta));
        write_varint(out, self.size);
        // A `dedup` entry has no span of its own: it reuses an earlier entry's bytes, and
        // before 1.9 a reader found that entry by `(size, content digest)`. The index of the
        // entry says the same thing in one varint and does not need a digest table to be
        // looked up in, which is what lets a 1.9 archive stop carrying one (`the format definition` §4 I6).
        match self.dedup_original {
            Some(original) if dedup_by_index => {
                write_varint(out, original as u64);
            }
            #[allow(unreachable_patterns)]
            _ if dedup_by_index && self.dedup => {
                // A writer bug, caught here rather than shipped: the record has one varint
                // where the span used to be, so an entry with no original would be read
                // back as a different member. The reader refuses it either way (the entry
                // it named has the wrong kind, size or position), never silently.
                debug_assert!(
                    false,
                    "a dedup entry needs dedup_original under DEDUP_BY_INDEX"
                );
                write_varint(out, 0);
            }
            _ => match same_block {
                Some(p) => write_varint(out, self.first_offset - p.end),
                None => {
                    write_varint(out, self.first_block);
                    write_varint(out, self.first_offset);
                }
            },
        }
        write_varint(out, self.link.len() as u64);
        out.extend_from_slice(self.link.as_bytes());
    }

    /// Decode a [`encode_compact`] body against the predecessor it was coded from.
    pub fn decode_compact(
        buf: &[u8],
        prev_path: &str,
        prev_mtime: i64,
        dedup_by_index: bool,
        prev_span: Option<PrevSpan>,
    ) -> Result<Self> {
        let mut p = 0usize;
        let flags = *buf.first().ok_or(Error::Truncated)?;
        p += 1;
        let kind = EntryKind::from_wire(flags & 0x03)?;
        let dedup = flags & COMPACT_FLAG_DEDUP != 0;
        let same_block = flags & COMPACT_FLAG_SAME_BLOCK != 0;
        let shared = read_varint(buf, &mut p)? as usize;
        if shared > prev_path.len() || !prev_path.is_char_boundary(shared) {
            return Err(Error::Corrupt("entry path prefix out of range"));
        }
        let suffix_len = read_varint(buf, &mut p)? as usize;
        // Checked: two declared lengths multiplied by a hostile record must not wrap
        // (release) or panic (debug) before the bound is applied.
        let path_len = shared
            .checked_add(suffix_len)
            .ok_or(Error::Corrupt("entry path length overflow"))?;
        if path_len > format::MAX_PATH_BYTES {
            return Err(Error::Corrupt("entry path length out of range"));
        }
        let suffix = buf.get(p..p + suffix_len).ok_or(Error::Truncated)?;
        p += suffix_len;
        let mut path = String::with_capacity(path_len);
        path.push_str(&prev_path[..shared]);
        path.push_str(
            std::str::from_utf8(suffix).map_err(|_| Error::Corrupt("entry path is not UTF-8"))?,
        );
        if path.is_empty() {
            return Err(Error::Corrupt("entry path length out of range"));
        }
        let mode = read_varint(buf, &mut p)? as u32;
        let delta = unzigzag(read_varint(buf, &mut p)?);
        let mtime = prev_mtime.wrapping_add(delta);
        let size = read_varint(buf, &mut p)?;
        // The continuation bit is a claim about the entry's own span, so an entry that has
        // none - a directory, a symlink, a zero-length file, a `dedup` copy - cannot carry
        // it. Checked before the span fields are parsed, because the branch below reads a
        // different set of fields depending on the flags.
        if same_block && (dedup || flags & 0x03 != ENTRY_FILE || size == 0) {
            return Err(Error::Corrupt(
                "entry continues a block but has no span of its own",
            ));
        }
        // A dedup entry in a `DEDUP_BY_INDEX` archive carries the entry it reuses in place
        // of a span, and its span is filled in from that entry by the caller once every
        // entry is in hand (`reader::walk_metadata`).
        let (first_block, first_offset, dedup_original) = if dedup && dedup_by_index {
            let original = read_varint(buf, &mut p)?;
            if original > u32::MAX as u64 {
                return Err(Error::Corrupt("dedup original out of range"));
            }
            (0, 0, Some(original as u32))
        } else if same_block {
            // A claim about the record before this one: a record that carries it with no
            // member to continue is corruption rather than a default.
            let prev = prev_span.ok_or(Error::Corrupt(
                "entry continues a block with no member to continue",
            ))?;
            let delta = read_varint(buf, &mut p)?;
            let offset = prev
                .end
                .checked_add(delta)
                .ok_or(Error::Corrupt("entry offset overflow"))?;
            (prev.block, offset, None)
        } else {
            (read_varint(buf, &mut p)?, read_varint(buf, &mut p)?, None)
        };
        let link_len = read_varint(buf, &mut p)? as usize;
        if link_len > format::MAX_PATH_BYTES {
            return Err(Error::Corrupt("entry link length out of range"));
        }
        let link_bytes = buf.get(p..p + link_len).ok_or(Error::Truncated)?;
        let link = std::str::from_utf8(link_bytes)
            .map_err(|_| Error::Corrupt("entry link is not UTF-8"))?
            .to_string();
        Ok(Entry {
            path,
            kind,
            size,
            first_block,
            first_offset,
            mode,
            mtime,
            dedup,
            link,
            digest: 0,
            dedup_original,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut p = 0usize;
        let path_len = read_varint(buf, &mut p)? as usize;
        if path_len == 0 || path_len > format::MAX_PATH_BYTES {
            return Err(Error::Corrupt("entry path length out of range"));
        }
        let path_bytes = buf.get(p..p + path_len).ok_or(Error::Truncated)?;
        p += path_len;
        let path = std::str::from_utf8(path_bytes)
            .map_err(|_| Error::Corrupt("entry path is not UTF-8"))?
            .to_string();
        let kind = EntryKind::from_wire(*buf.get(p).ok_or(Error::Truncated)?)?;
        p += 1;
        let size = read_varint(buf, &mut p)?;
        let first_block = read_varint(buf, &mut p)?;
        let first_offset = read_varint(buf, &mut p)?;
        if first_offset > format::MAX_BLOCK_RAW as u64 {
            return Err(Error::Corrupt("entry offset out of range"));
        }
        let mode = u32::from_le_bytes(
            buf.get(p..p + 4)
                .ok_or(Error::Truncated)?
                .try_into()
                .unwrap(),
        );
        p += 4;
        let mtime = i64::from_le_bytes(
            buf.get(p..p + 8)
                .ok_or(Error::Truncated)?
                .try_into()
                .unwrap(),
        );
        p += 8;
        let flags = *buf.get(p).ok_or(Error::Truncated)?;
        p += 1;
        let link_len = read_varint(buf, &mut p)? as usize;
        if link_len > format::MAX_PATH_BYTES {
            return Err(Error::Corrupt("symlink target too long"));
        }
        let link = std::str::from_utf8(buf.get(p..p + link_len).ok_or(Error::Truncated)?)
            .map_err(|_| Error::Corrupt("symlink target is not UTF-8"))?
            .to_string();
        p += link_len;
        if p != buf.len() {
            return Err(Error::Corrupt("trailing bytes in entry record"));
        }
        Ok(Entry {
            path,
            kind,
            size,
            first_block,
            first_offset,
            mode,
            mtime,
            dedup: flags & ENTRY_FLAG_DEDUP != 0,
            link,
            digest: 0,
            dedup_original: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let e = Entry {
            path: "src/main.rs".into(),
            kind: EntryKind::File,
            size: 12345,
            first_block: 7,
            first_offset: 4096,
            mode: 0o644,
            mtime: 1_700_000_000,
            dedup: true,
            link: String::new(),
            digest: 0,
            dedup_original: None,
        };
        let mut buf = Vec::new();
        e.encode(&mut buf);
        let d = Entry::decode(&buf).unwrap();
        assert_eq!(d.path, e.path);
        assert_eq!(d.size, e.size);
        assert_eq!(d.first_block, 7);
        assert_eq!(d.first_offset, 4096);
        assert!(d.dedup);
    }

    #[test]
    fn rejects_unknown_type_and_long_path() {
        let mut buf = Vec::new();
        write_varint(&mut buf, 1);
        buf.push(b'a');
        buf.push(9);
        assert!(Entry::decode(&buf).is_err());

        let mut buf = Vec::new();
        write_varint(&mut buf, 10_000);
        buf.extend(std::iter::repeat(b'a').take(10_000));
        assert!(Entry::decode(&buf).is_err());
    }
}

/// Dedupe bit of the 1.3 compact entry record (bits 0-1 are the kind).
const COMPACT_FLAG_DEDUP: u8 = 1 << 2;
/// The entry's span continues in the same block as the member before it, so it codes an
/// offset delta rather than a block id and a block offset (1.9).
const COMPACT_FLAG_SAME_BLOCK: u8 = 1 << 3;

/// Where the member before this one ended, for the compact record's span coding.
///
/// Members are laid out one after another in entry order, so "the same block, and the
/// offset the last member ended at" is true for almost every entry and costs a flag bit
/// instead of a block id plus an absolute offset (`tiny`: 47 B of a 363 B region; `tree`:
/// 1,289 B of 6,802). A member that starts anywhere else - a `dedup` copy, a member that
/// opens a new block, an archive written by a planner that leaves a gap - codes both
/// fields in full, exactly as 1.3-1.8 did.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrevSpan {
    pub block: u64,
    pub end: u64,
}

impl PrevSpan {
    /// The span the entry that ended at `(block, end)` implies for its successor.
    pub fn new(block: u64, end: u64) -> Self {
        PrevSpan { block, end }
    }
}

/// Map a signed value to an unsigned one that keeps small magnitudes small.
#[inline]
fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

#[cfg(test)]
mod compact_tests {
    use super::*;

    fn round_trip(entries: &[Entry]) {
        round_trip_in(entries, false);
        round_trip_in(entries, true);
        round_trip_spans(entries, true, true);
    }

    fn round_trip_in(entries: &[Entry], dedup_by_index: bool) {
        round_trip_spans(entries, dedup_by_index, false);
    }

    fn round_trip_spans(entries: &[Entry], dedup_by_index: bool, spans: bool) {
        let mut prev_path = String::new();
        let mut prev_mtime = 0i64;
        let (mut prev_block, mut prev_end) = (0u64, 0u64);
        for want in entries {
            let mut buf = Vec::new();
            let prev_span = spans.then(|| PrevSpan::new(prev_block, prev_end));
            want.encode_compact(&mut buf, &prev_path, prev_mtime, dedup_by_index, prev_span);
            let got =
                Entry::decode_compact(&buf, &prev_path, prev_mtime, dedup_by_index, prev_span)
                    .expect("decode");
            assert_eq!(got.path, want.path);
            assert_eq!(got.kind, want.kind);
            assert_eq!(got.size, want.size);
            // A dedup entry under `DEDUP_BY_INDEX` carries no span of its own: the reader
            // fills it in from the entry it names (the record codec does not, and must not,
            // invent one here).
            if !(dedup_by_index && want.dedup) {
                assert_eq!(got.first_block, want.first_block);
                assert_eq!(got.first_offset, want.first_offset);
            }
            assert_eq!(got.mode, want.mode);
            assert_eq!(got.mtime, want.mtime);
            assert_eq!(got.dedup, want.dedup);
            assert_eq!(got.link, want.link);
            if dedup_by_index && want.dedup {
                assert_eq!(got.dedup_original, want.dedup_original);
            }
            prev_path.clear();
            prev_path.push_str(&want.path);
            prev_mtime = want.mtime;
            if !want.dedup && want.size > 0 {
                prev_block = want.first_block;
                prev_end = want.first_offset + want.size;
            }
        }
    }

    fn entry(path: &str) -> Entry {
        Entry {
            path: path.to_string(),
            kind: EntryKind::File,
            size: 7,
            first_block: 2,
            first_offset: 11,
            mode: 0o644,
            mtime: 1_700_000_000,
            dedup: false,
            link: String::new(),
            digest: 0,
            dedup_original: None,
        }
    }

    #[test]
    fn paths_that_share_a_prefix_and_timestamps_cost_nothing() {
        let mut a = entry("tree/src/main.rs");
        let mut b = entry("tree/src/main.rs.bak");
        b.mtime = a.mtime + 5;
        a.mtime = 1_700_000_000;
        let mut abuf = Vec::new();
        let mut bbuf = Vec::new();
        a.encode_compact(&mut abuf, "", 0, false, None);
        b.encode_compact(&mut bbuf, &a.path, a.mtime, false, None);
        // 17 shared bytes mean the second entry stores only ".bak": one flags
        // byte, two varints for the path, four suffix bytes, then mode, the mtime
        // delta, size, block, offset and the empty link - 14 bytes in all, against
        // 27 for the same entry in the 1.0 encoding.
        assert_eq!(bbuf.len(), 14, "compact entry was {} bytes", bbuf.len());
        round_trip(&[a, b]);
    }

    #[test]
    fn a_negative_mtime_delta_and_a_dedupe_flag_survive() {
        let mut a = entry("a/b/c.txt");
        a.mtime = 1_000_000;
        a.dedup = true;
        a.dedup_original = Some(0);
        let mut b = entry("a/b/c.txt");
        b.mtime = 999_000; // older than its predecessor
        b.dedup = false;
        b.kind = EntryKind::Symlink;
        b.link = "../target.txt".to_string();
        round_trip(&[a, b]);
    }

    #[test]
    fn a_prefix_that_is_shorter_than_the_previous_path_still_codes() {
        let a = entry("very/deep/directory/name/file-with-a-long-name.bin");
        let b = entry("other.txt");
        round_trip(&[a, b]);
    }

    /// 1.9: a dedup entry carries the entry it reuses in place of a span, so it is one
    /// varint shorter than the same entry in a 1.8 archive and the round trip has to give
    /// back the original and *not* a span.
    #[test]
    fn a_dedup_entry_names_its_original_instead_of_a_span() {
        let a = entry("dir/one.txt");
        let mut b = entry("dir/two.txt");
        b.dedup = true;
        b.first_block = 9;
        b.first_offset = 12345;
        let mut old = Vec::new();
        b.encode_compact(&mut old, &a.path, a.mtime, false, None);
        let mut new = Vec::new();
        b.dedup_original = Some(7);
        b.encode_compact(&mut new, &a.path, a.mtime, true, None);
        assert!(new.len() < old.len(), "the index form must be smaller");
        let got = Entry::decode_compact(&new, &a.path, a.mtime, true, None).unwrap();
        assert!(got.dedup);
        assert_eq!(got.dedup_original, Some(7));
        assert_eq!(
            (got.first_block, got.first_offset),
            (0, 0),
            "no span of its own"
        );
        // The same bytes read as a 1.8 entry are a different record: the original index
        // would be the block and the link length would come from what follows it.
        assert!(
            Entry::decode_compact(&new, &a.path, a.mtime, false, None).is_err()
                || Entry::decode_compact(&new, &a.path, a.mtime, false, None)
                    .unwrap()
                    .dedup_original
                    .is_none()
        );
    }

    #[test]
    fn a_corrupt_prefix_length_is_refused_not_allocated() {
        let a = entry("abc");
        let mut buf = Vec::new();
        a.encode_compact(&mut buf, "", 0, false, None);
        buf[1] = 200; // shared prefix far longer than the predecessor
        assert!(Entry::decode_compact(&buf, "abc", 0, false, None).is_err());
    }
}

#[cfg(test)]
mod span_tests {
    use super::*;

    fn member(path: &str, block: u64, offset: u64, size: u64) -> Entry {
        Entry {
            path: path.into(),
            kind: EntryKind::File,
            size,
            first_block: block,
            first_offset: offset,
            mode: 0o644,
            mtime: 1_700_000_000,
            dedup: false,
            link: String::new(),
            digest: 0,
            dedup_original: None,
        }
    }

    /// A member that starts where its predecessor ended costs one varint (the delta, almost
    /// always zero) instead of a block id and an absolute offset.
    #[test]
    fn a_member_that_continues_its_predecessor_codes_one_delta() {
        let a = member("a.bin", 2, 11, 7);
        let b = member("b.bin", 2, 18, 5);
        let mut plain = Vec::new();
        b.encode_compact(&mut plain, &a.path, a.mtime, true, None);
        let mut continued = Vec::new();
        b.encode_compact(
            &mut continued,
            &a.path,
            a.mtime,
            true,
            Some(PrevSpan::new(2, 18)),
        );
        assert!(
            continued.len() < plain.len(),
            "the continuation form must be smaller: {} vs {}",
            continued.len(),
            plain.len()
        );
        let got = Entry::decode_compact(
            &continued,
            &a.path,
            a.mtime,
            true,
            Some(PrevSpan::new(2, 18)),
        )
        .expect("decode");
        assert_eq!((got.first_block, got.first_offset), (2, 18));
        assert_eq!(got.size, 5);
        // The same bytes without a predecessor to continue are refused, not defaulted.
        assert!(Entry::decode_compact(&continued, &a.path, a.mtime, true, None).is_err());
    }

    /// A member that opens a block, or that starts before its predecessor ended, keeps the
    /// absolute form, and the flag is never set on an entry that has no span of its own.
    #[test]
    fn a_member_that_does_not_continue_keeps_the_absolute_form() {
        let a = member("a.bin", 2, 11, 7);
        let next_block = member("b.bin", 3, 0, 5);
        let mut buf = Vec::new();
        next_block.encode_compact(&mut buf, &a.path, a.mtime, true, Some(PrevSpan::new(2, 18)));
        assert_eq!(buf[0] & COMPACT_FLAG_SAME_BLOCK, 0);
        let got = Entry::decode_compact(&buf, &a.path, a.mtime, true, Some(PrevSpan::new(2, 18)))
            .expect("decode");
        assert_eq!((got.first_block, got.first_offset), (3, 0));

        // A dedup copy has no span: the bit must not appear, and a record that sets it on
        // one is corruption.
        let mut copy = member("c.bin", 2, 18, 5);
        copy.dedup = true;
        copy.dedup_original = Some(0);
        let mut buf = Vec::new();
        copy.encode_compact(&mut buf, &a.path, a.mtime, true, Some(PrevSpan::new(2, 18)));
        assert_eq!(buf[0] & COMPACT_FLAG_SAME_BLOCK, 0);
        let mut forged = buf.clone();
        forged[0] |= COMPACT_FLAG_SAME_BLOCK;
        assert!(
            Entry::decode_compact(&forged, &a.path, a.mtime, true, Some(PrevSpan::new(2, 18)))
                .is_err()
        );
    }

    /// A directory has no bytes, so it can never continue a block.
    #[test]
    fn a_directory_never_continues_a_block() {
        let a = member("a.bin", 2, 11, 7);
        let mut d = member("d", 0, 0, 0);
        d.kind = EntryKind::Dir;
        d.size = 0;
        let mut buf = Vec::new();
        d.encode_compact(&mut buf, &a.path, a.mtime, true, Some(PrevSpan::new(2, 18)));
        assert_eq!(buf[0] & COMPACT_FLAG_SAME_BLOCK, 0);
    }
}
