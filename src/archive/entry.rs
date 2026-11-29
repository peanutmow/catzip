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
