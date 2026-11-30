//! Archive writer: plan, metadata, blocks, index, footer.
//!
//! The writer walks the input once to plan block boundaries (so metadata can be
//! written before any payload, which is what makes listing and random access
//! cheap), then reads the files a second time to compress. It writes in windows
//! of blocks so memory is bounded by `threads × block`, never by the archive.

use crate::archive::entry::{Entry, EntryKind};
use crate::archive::format::{self, features, kinds};
use crate::archive::index::{BlockDesc, Index};
use crate::archive::pathsafe;
use crate::codec::{self, Profile};
use crate::error::{Error, Result};
use crate::varint::write_varint;
use crate::xxh64::Xxh64;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct Options {
    pub profile: Profile,
    pub block_size: Option<usize>,
    pub threads: usize,
    pub memory: u64,
    pub dedupe: bool,
    /// `Some(0)` means store only; the CLI maps other levels to a profile.
    pub level: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            profile: Profile::Balanced,
            block_size: None,
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(16),
            memory: 4 << 30,
            dedupe: true,
            level: None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub blocks: usize,
    pub input_bytes: u64,
    pub archive_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub pack_seconds: f64,
    /// Blocks written per codec id (store, fast, lz, cm).
    pub per_codec: [usize; 4],
}

struct Scanned {
    disk: PathBuf,
    stored: String,
    kind: EntryKind,
    size: u64,
    mode: u32,
    mtime: i64,
    link: String,
}

fn mtime_of(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn mode_of(md: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode()
}

#[cfg(not(unix))]
fn mode_of(_md: &fs::Metadata) -> u32 {
    0
}

fn walk(root: &Path, stored: String, out: &mut Vec<Scanned>, skip: &Path) -> Result<()> {
    let md = fs::symlink_metadata(root)
        .map_err(|e| Error::Io(format!("stat {}: {e}", root.display())))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(root)
            .map_err(|e| Error::Io(format!("readlink {}: {e}", root.display())))?;
        let link = target
            .to_str()
            .ok_or(Error::InvalidInput("symlink target is not UTF-8"))?
            .to_string();
        out.push(Scanned {
            disk: root.to_path_buf(),
            stored,
            kind: EntryKind::Symlink,
            size: 0,
            mode: mode_of(&md),
            mtime: mtime_of(&md),
            link,
        });
        return Ok(());
    }
    if ft.is_dir() {
        out.push(Scanned {
            disk: root.to_path_buf(),
            stored: stored.clone(),
            kind: EntryKind::Dir,
            size: 0,
            mode: mode_of(&md),
            mtime: mtime_of(&md),
            link: String::new(),
        });
        let mut items: Vec<(String, PathBuf)> = Vec::new();
        for item in fs::read_dir(root)
            .map_err(|e| Error::Io(format!("read_dir {}: {e}", root.display())))?
        {
            let item = item.map_err(|e| Error::Io(format!("read_dir: {e}")))?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| Error::InvalidInput("file name is not UTF-8"))?;
            items.push((name, item.path()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in items {
            if path == skip {
                continue;
            }
            let child_stored = format!("{stored}/{name}");
            walk(&path, child_stored, out, skip)?;
        }
        return Ok(());
    }
    if !ft.is_file() {
        return Err(Error::InvalidInput(
            "unsupported file type (device or socket)",
        ));
    }
    out.push(Scanned {
        disk: root.to_path_buf(),
        stored,
        kind: EntryKind::File,
        size: md.len(),
        mode: mode_of(&md),
        mtime: mtime_of(&md),
        link: String::new(),
    });
    Ok(())
}

fn hash_file(path: &Path) -> Result<u64> {
    let mut f = File::open(path).map_err(|e| Error::Io(format!("open {}: {e}", path.display())))?;
    let mut h = Xxh64::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::Io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.digest())
}

fn encode_window(
    blocks: &[(u32, Vec<u8>)],
    first_index: u32,
    profile: Profile,
    threads: usize,
    tail: Option<&[u8]>,
) -> Vec<codec::Encoded> {
    let n = blocks.len();
    if n == 0 {
        return Vec::new();
    }
    // The history of block i is the raw content of block i-1: inside the window
    // that is the previous item, and for the first item it is the last block of
    // the previous window. Only the max lane is allowed to spend it.
    let history_for = |i: usize| -> Option<(u32, &[u8])> {
        if profile != Profile::Max {
            return None;
        }
        if i == 0 {
            return tail
                .filter(|t| !t.is_empty())
                .and_then(|t| first_index.checked_sub(1).map(|id| (id, t)));
        }
        Some((first_index + i as u32 - 1, blocks[i - 1].1.as_slice()))
    };
    if threads <= 1 || n == 1 {
        return blocks
            .iter()
            .enumerate()
            .map(|(i, (_, b))| codec::encode_with_history(b, profile, history_for(i)))
            .collect();
    }
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<codec::Encoded>>> = Mutex::new((0..n).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..threads.min(n) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let enc = codec::encode_with_history(&blocks[i].1, profile, history_for(i));
                slots.lock().unwrap()[i] = Some(enc);
            });
        }
    });
    slots
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|o| o.unwrap())
        .collect()
}

fn allocate(e: &mut Entry, size: u64, block_raw: &mut Vec<u32>, cur: &mut usize, bs: usize) {
    e.first_block = block_raw.len() as u64;
    e.first_offset = *cur as u64;
    let mut remaining = size;
    while remaining > 0 {
        let space = bs - *cur;
        let take = space.min(remaining as usize);
        *cur += take;
        remaining -= take as u64;
        if *cur == bs {
            block_raw.push(bs as u32);
            *cur = 0;
        }
    }
}

struct DataWriter<'a> {
    w: BufWriter<&'a mut File>,
    pos: u64,
    blocks: Vec<BlockDesc>,
    per_codec: [usize; 4],
    /// Raw bytes of the last block written, the history candidate for the first
    /// block of the next window.
    history_tail: Vec<u8>,
    /// True once any block referenced its predecessor, so the header has to
    /// declare the feature.
    used_history: bool,
}

impl<'a> DataWriter<'a> {
    /// Rewrite the header so it declares the history feature, once any block has
    /// actually used one. The header is written before the blocks (metadata comes
    /// first), so the bit can only be set afterwards; the write is at offset 0 and
    /// the file is seekable, and the header checksum is recomputed.
    fn patch_header_features(&mut self) -> Result<()> {
        if !self.used_history {
            return Ok(());
        }
        self.w.flush().map_err(io)?;
        let f = self.w.get_mut();
        f.seek(SeekFrom::Start(0))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let header = format::Header {
            major: format::VERSION_MAJOR,
            minor: format::VERSION_MINOR_HISTORY,
            required_features: features::HISTORY,
            header_bytes: format::HEADER_BYTES as u32,
        };
        f.write_all(&header.encode()).map_err(io)?;
        f.seek(SeekFrom::Start(self.pos))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        Ok(())
    }

    fn flush_window(&mut self, pending: &mut Vec<(u32, Vec<u8>)>, opts: &Options, threads: usize) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(pending);
        let first_index = self.blocks.len() as u32;
        let tail = if self.history_tail.is_empty() {
            None
        } else {
            Some(self.history_tail.as_slice())
        };
        let encoded = encode_window(&items, first_index, opts.profile, threads, tail);
        for ((raw_len, raw), enc) in items.into_iter().zip(encoded.into_iter()) {
            self.history_tail = if opts.profile == Profile::Max { raw } else { Vec::new() };
            let stored_len = enc.payload.len() as u32;
            let index = self.blocks.len() as u32;
            let h = format::BlockHeader {
                block_index: index,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
                flags: if enc.history {
                    format::BLOCK_FLAG_HISTORY
                } else {
                    0
                },
                stored_digest: codec::stored_digest(&enc.payload),
            };
            let hb = h.encode();
            let mut rec = Vec::with_capacity(1 + 10 + 32);
            format::record_header(kinds::BLOCK, hb.len() + enc.payload.len(), &mut rec);
            let header_off = self.pos + rec.len() as u64;
            rec.extend_from_slice(&hb);
            rec.extend_from_slice(&enc.payload);
            self.w.write_all(&rec).map_err(io)?;
            self.blocks.push(BlockDesc {
                record_offset: header_off,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
            });
            self.pos += rec.len() as u64;
            self.per_codec[enc.codec as usize] += 1;
            if enc.history {
                self.used_history = true;
            }
        }
        Ok(())
    }
}

/// Create `archive` from `inputs`. Returns what was written and how long it took.
pub fn create(archive: &Path, inputs: &[PathBuf], opts: &Options) -> Result<Summary> {
    let t0 = Instant::now();
    if inputs.is_empty() {
        return Err(Error::InvalidInput("no input paths"));
    }
    let archive_abs = if archive.exists() {
        fs::canonicalize(archive).unwrap_or_else(|_| archive.to_path_buf())
    } else {
        archive.to_path_buf()
    };

    let mut scanned: Vec<Scanned> = Vec::new();
    for input in inputs {
        let name = input
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(Error::InvalidInput("input path has no file name component"))?
            .to_string();
        walk(input, name, &mut scanned, &archive_abs)?;
    }

    // Normalize and reject duplicates early: two members with one name would make
    // extraction order-dependent.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (i, s) in scanned.iter_mut().enumerate() {
        s.stored = pathsafe::normalize_stored(&s.stored)?;
        if seen.insert(s.stored.clone(), i).is_some() {
            return Err(Error::InvalidInput("duplicate member path"));
        }
    }

    let block_size = opts
        .block_size
        .unwrap_or_else(|| match opts.level {
            Some(0) => 4 << 20,
            Some(1..=3) => 1 << 20,
            Some(8..=9) => 8 << 20,
            _ => opts.profile.block_size(),
        })
        .clamp(64 << 10, format::MAX_BLOCK_RAW as usize);

    // ---- plan -------------------------------------------------------------
    let mut entries: Vec<Entry> = Vec::with_capacity(scanned.len());
    let mut digests: Vec<u64> = Vec::with_capacity(scanned.len());
    let mut block_raw: Vec<u32> = Vec::new();
    let mut cur: usize = 0;
    let mut dedupe_map: HashMap<(u64, u64), usize> = HashMap::new();
    let mut dedup_saved = 0u64;

    for s in &scanned {
        let mut e = Entry {
            path: s.stored.clone(),
            kind: s.kind,
            size: s.size,
            first_block: block_raw.len() as u64,
            first_offset: cur as u64,
            mode: s.mode,
            mtime: s.mtime,
            dedup: false,
            link: s.link.clone(),
            digest: 0,
        };
        let mut digest = 0u64;
        if s.kind == EntryKind::File {
            digest = hash_file(&s.disk)?;
            if s.size > 0 {
                if opts.dedupe {
                    if let Some(&prev) = dedupe_map.get(&(s.size, digest)) {
                        let p = &entries[prev];
                        e.first_block = p.first_block;
                        e.first_offset = p.first_offset;
                        e.dedup = true;
                        dedup_saved += s.size;
                    } else {
                        dedupe_map.insert((s.size, digest), entries.len());
                        allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size);
                    }
                } else {
                    allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size);
                }
            }
        }
        e.digest = digest;
        digests.push(digest);
        entries.push(e);
    }
    if cur > 0 {
        block_raw.push(cur as u32);
    }

    // ---- metadata ---------------------------------------------------------
    let mut f = File::create(archive)
        .map_err(|e| Error::Io(format!("create {}: {e}", archive.display())))?;
    let mut w = BufWriter::with_capacity(1 << 20, &mut f);
    let header = format::Header {
        major: format::VERSION_MAJOR,
        minor: format::VERSION_MINOR,
        required_features: features::NONE,
        header_bytes: format::HEADER_BYTES as u32,
    };
    w.write_all(&header.encode()).map_err(io)?;
    let meta_off = format::HEADER_BYTES as u64;
    let mut meta = Vec::new();
    for e in &entries {
        let mut body = Vec::new();
        e.encode(&mut body);
        format::record_header(kinds::ENTRY, body.len(), &mut meta);
        meta.extend_from_slice(&body);
    }
    let mut end = Vec::new();
    write_varint(&mut end, entries.len() as u64);
    // The metadata has no per-record checksum, so one digest over the whole
    // region is what makes a flipped path or length fail at open instead of at
    // extraction. It covers every byte before this record.
    end.extend_from_slice(&crate::xxh64::xxh64(&meta).to_le_bytes());
    format::record_header(kinds::META_END, end.len(), &mut meta);
    meta.extend_from_slice(&end);
    w.write_all(&meta).map_err(io)?;
    let meta_len = meta.len() as u64;
    let pos = meta_off + meta_len;

    // ---- data -------------------------------------------------------------
    let threads = opts.threads.max(1);
    // Bytes of encoder state per input byte, measured by the engines: the LZ
    // finder's tables dominate (the original engine: 34 B/input byte at level >= 8), and CM adds
    // its counter table (~40 MiB) per block in flight.
    let footprint = match opts.profile {
        Profile::Fast => 4,
        Profile::Balanced => 36,
        // The max lane runs LZ and CM; measured pack RSS is ~370 MB for a 32 MiB
        // block (16 B/input byte plus the 128 MiB CM table), so 16 B/byte is the
        // conservative figure that lets the 4 GiB default keep 7 blocks in flight
        // instead of 3. The old 36 B/byte was the original engine's LZ table figure and wasted
        // two thirds of the memory budget on this block geometry.
        Profile::Max => 16,
    };
    let fixed_per_block: usize = if opts.profile == Profile::Max { 64 << 20 } else { 0 };
    let by_memory = (opts.memory as usize / (block_size * footprint + fixed_per_block).max(1)).max(1);
    let window = threads.saturating_mul(2).min(by_memory).max(1);

    let mut dw = DataWriter {
        w,
        pos,
        history_tail: Vec::new(),
        used_history: false,
        blocks: Vec::with_capacity(block_raw.len()),
        per_codec: [0; 4],
    };
    let mut pending: Vec<(u32, Vec<u8>)> = Vec::with_capacity(window);
    let mut buf: Vec<u8> = Vec::with_capacity(block_size);
    let mut block_id = 0usize;
    let mut chunk = vec![0u8; 1 << 20];

    for (idx, s) in scanned.iter().enumerate() {
        let e = &entries[idx];
        if s.kind != EntryKind::File || e.dedup || e.size == 0 {
            continue;
        }
        let mut fh = File::open(&s.disk)
            .map_err(|err| Error::Io(format!("open {}: {err}", s.disk.display())))?;
        let mut hasher = Xxh64::new();
        loop {
            let n = fh
                .read(&mut chunk)
                .map_err(|err| Error::Io(format!("read {}: {err}", s.disk.display())))?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
            let mut part = &chunk[..n];
            while !part.is_empty() {
                let target = block_raw[block_id] as usize;
                let space = target - buf.len();
                let take = space.min(part.len());
                buf.extend_from_slice(&part[..take]);
                part = &part[take..];
                if buf.len() == target {
                    pending.push((target as u32, std::mem::take(&mut buf)));
                    buf.reserve(block_size);
                    block_id += 1;
                    if pending.len() >= window {
                        dw.flush_window(&mut pending, opts, threads)?;
                    }
                }
            }
        }
        if hasher.digest() != e.digest {
            return Err(Error::Io(format!(
                "{} changed while packing (digest mismatch)",
                s.disk.display()
            )));
        }
    }
    dw.flush_window(&mut pending, opts, threads)?;
    dw.patch_header_features()?;
    if !buf.is_empty() || block_id != block_raw.len() {
        return Err(Error::Io(
            "internal: block plan and data pass disagree".into(),
        ));
    }

    // ---- index ------------------------------------------------------------
    let per_codec = dw.per_codec;
    let blocks_written = dw.blocks;
    let mut w = dw.w;
    let index = Index {
        blocks: blocks_written,
        digests,
    };
    let index_body = index.encode();
    let index_off = dw.pos;
    let mut rec = Vec::new();
    format::record_header(kinds::INDEX, index_body.len(), &mut rec);
    rec.extend_from_slice(&index_body);
    w.write_all(&rec).map_err(io)?;
    let pos = index_off + rec.len() as u64;
    let index_len = rec.len() as u64;

    // ---- footer -----------------------------------------------------------
    let footer = format::Footer {
        flags: 0,
        index_off,
        index_len,
        meta_off,
        meta_len,
        entry_count: entries.len() as u64,
        block_count: block_raw.len() as u64,
        total_len: pos + format::FOOTER_BYTES as u64,
    };
    w.write_all(&footer.encode()).map_err(io)?;
    w.flush().map_err(io)?;
    drop(w);
    let archive_bytes = fs::metadata(archive)
        .map_err(|e| Error::Io(format!("stat archive: {e}")))?
        .len();

    Ok(Summary {
        entries: entries.len(),
        files: entries.iter().filter(|e| e.kind == EntryKind::File).count(),
        dirs: entries.iter().filter(|e| e.kind == EntryKind::Dir).count(),
        symlinks: entries
            .iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .count(),
        blocks: block_raw.len(),
        input_bytes: scanned.iter().map(|s| s.size).sum(),
        archive_bytes,
        dedup_saved_bytes: dedup_saved,
        pack_seconds: t0.elapsed().as_secs_f64(),
        per_codec,
    })
}

fn io(e: std::io::Error) -> Error {
    Error::Io(format!("write: {e}"))
}
