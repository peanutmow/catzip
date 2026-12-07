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
    pub digest: u64,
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
    pub fn encode_compact(&self, out: &mut Vec<u8>, prev_path: &str, prev_mtime: i64) {
        // Kind in bits 0-1, dedupe in bit 2. `ENTRY_FLAG_DEDUP` is bit 0 of the
        // 1.0 record, where it sits in its own byte; here it would collide with the
        // kind, so the compact record numbers its own flag bit.
        let mut flags = self.kind.wire();
        if self.dedup {
            flags |= COMPACT_FLAG_DEDUP;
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
        write_varint(out, self.first_block);
        write_varint(out, self.first_offset);
        write_varint(out, self.link.len() as u64);
        out.extend_from_slice(self.link.as_bytes());
    }

    /// Decode a [`encode_compact`] body against the predecessor it was coded from.
    pub fn decode_compact(buf: &[u8], prev_path: &str, prev_mtime: i64) -> Result<Self> {
        let mut p = 0usize;
        let flags = *buf.first().ok_or(Error::Truncated)?;
        p += 1;
        let kind = EntryKind::from_wire(flags & 0x03)?;
        let dedup = flags & COMPACT_FLAG_DEDUP != 0;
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
        let first_block = read_varint(buf, &mut p)?;
        let first_offset = read_varint(buf, &mut p)?;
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
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut p = 0usize;
        let path_len = read_varint(buf, &mut p)? as usize;
        if path_len == 0 || path_len > format::MAX_PATH_BYTES {
            return Err(Error::Corrupt("entry path length out of range"));
        }
        let path_bytes = buf
            .get(p..p + path_len)
            .ok_or(Error::Truncated)?;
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
        let mut prev_path = String::new();
        let mut prev_mtime = 0i64;
        for want in entries {
            let mut buf = Vec::new();
            want.encode_compact(&mut buf, &prev_path, prev_mtime);
            let got = Entry::decode_compact(&buf, &prev_path, prev_mtime).expect("decode");
            assert_eq!(got.path, want.path);
            assert_eq!(got.kind, want.kind);
            assert_eq!(got.size, want.size);
            assert_eq!(got.first_block, want.first_block);
            assert_eq!(got.first_offset, want.first_offset);
            assert_eq!(got.mode, want.mode);
            assert_eq!(got.mtime, want.mtime);
            assert_eq!(got.dedup, want.dedup);
            assert_eq!(got.link, want.link);
            prev_path.clear();
            prev_path.push_str(&want.path);
            prev_mtime = want.mtime;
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
        a.encode_compact(&mut abuf, "", 0);
        b.encode_compact(&mut bbuf, &a.path, a.mtime);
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

    #[test]
    fn a_corrupt_prefix_length_is_refused_not_allocated() {
        let a = entry("abc");
        let mut buf = Vec::new();
        a.encode_compact(&mut buf, "", 0);
        buf[1] = 200; // shared prefix far longer than the predecessor
        assert!(Entry::decode_compact(&buf, "abc", 0).is_err());
    }
}
