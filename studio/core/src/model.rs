// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The archive listing a list view draws.
//!
//! Five columns - Name, Size, Packed, Ratio, Modified - because those are the
//! five a person can act on. Everything else about a CAT archive (blocks, codec
//! per block, digests) lives in [`crate::ops::info`] where it belongs.
//!
//! **Packed and Ratio per member are an estimate, and the code says so.** The
//! container stores one payload per *block*, not per member: a block's
//! `stored_len` is what the codec produced for every member that shares it. The
//! attribution here divides each block's stored bytes over its members in
//! proportion to the raw bytes each contributes, which is exact for the common
//! one-member-per-block case and an estimate whenever members share a block.
//! The status bar's totals - size, packed, ratio - are the archive's own
//! numbers and are exact. the earlier notes asks the library for the
//! per-member figure; until it exists this is what the columns can honestly say.

use std::path::PathBuf;

use catformat::{Archive, EntryKind};

use crate::fmt;

/// One row of the list view.
#[derive(Debug, Clone)]
pub struct Row {
    /// Index into `Archive::entries`, so an operation names a member by the
    /// same string the container does.
    pub index: usize,
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub packed: Option<u64>,
    /// True when `packed` was divided out of a shared block rather than read.
    pub packed_is_estimate: bool,
    pub mtime: i64,
    /// The block this member starts in. The extraction planner groups members by
    /// block so that no block is decoded twice because of a chunk boundary.
    pub first_block: u64,
}

impl Row {
    pub fn is_dir(&self) -> bool {
        matches!(self.kind, EntryKind::Dir)
    }

    pub fn is_file(&self) -> bool {
        matches!(self.kind, EntryKind::File)
    }

    pub fn size_text(&self) -> String {
        fmt::size(self.size)
    }

    pub fn packed_text(&self) -> String {
        fmt::size(self.packed)
    }

    pub fn ratio_text(&self) -> String {
        fmt::ratio(self.size, self.packed)
    }

    pub fn modified_text(&self) -> String {
        fmt::timestamp(self.mtime)
    }
}

/// The columns the header can sort by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Name,
    Size,
    Packed,
    Ratio,
    Modified,
}

impl Column {
    pub const ALL: [Column; 5] = [
        Column::Name,
        Column::Size,
        Column::Packed,
        Column::Ratio,
        Column::Modified,
    ];

    /// The header text, and the width the list view asks for at 96 dpi.
    pub fn title(self) -> &'static str {
        match self {
            Column::Name => "Name",
            Column::Size => "Size",
            Column::Packed => "Packed",
            Column::Ratio => "Ratio",
            Column::Modified => "Modified",
        }
    }
}

/// An opened archive: the handle the jobs use, and the listing the window shows.
pub struct Opened {
    pub path: PathBuf,
    pub archive: Archive,
    pub view: ArchiveView,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("path", &self.path)
            .field("rows", &self.view.rows.len())
            .finish()
    }
}

impl Opened {
    /// Open `path` and build its listing. Callers run this on a worker thread.
    pub fn open(path: &std::path::Path) -> crate::Result<Opened> {
        let archive = Archive::open(path)?;
        let view = ArchiveView::build(path, &archive);
        Ok(Opened {
            path: path.to_path_buf(),
            archive,
            view,
        })
    }
}

/// The listing, with the totals the status bar prints.
#[derive(Debug, Clone)]
pub struct ArchiveView {
    pub path: PathBuf,
    pub rows: Vec<Row>,
    pub version: (u16, u16),
    pub blocks: usize,
    /// Payload bytes the archive stores, summed over blocks. Exact.
    pub packed_bytes: u64,
    /// Member bytes, summed over file members. Exact.
    pub size_bytes: u64,
    pub files: usize,
    pub dirs: usize,
    pub links: usize,
    /// The archive file's own length on disk. Exact.
    pub archive_bytes: u64,
    /// Sort column and direction, so a front-end's header click and the core's
    /// row order cannot disagree.
    pub sort: (Column, bool),
}

impl ArchiveView {
    /// Build a listing from an open archive.
    pub fn build(path: &std::path::Path, archive: &Archive) -> ArchiveView {
        let entries = archive.entries();
        let index = archive.index();
        let blocks = &index.blocks;

        // Each block covers a byte range of the concatenated member stream.
        let mut block_ranges: Vec<(u64, u64, u64)> = Vec::with_capacity(blocks.len());
        let mut at = 0u64;
        for b in blocks {
            let raw = b.raw_len as u64;
            block_ranges.push((at, at + raw, b.stored_len as u64));
            at += raw;
        }

        // Which members have payload bytes, and where those bytes start.
        let mut spans: Vec<(usize, u64, u64)> = Vec::with_capacity(entries.len());
        let mut pos = 0u64;
        for (i, e) in entries.iter().enumerate() {
            let has_payload = matches!(e.kind, EntryKind::File) && !e.dedup;
            if has_payload && e.size > 0 {
                spans.push((i, pos, pos + e.size));
                pos += e.size;
            }
        }

        // Attribute each block's stored bytes to the members it holds.
        let mut packed = vec![0u64; entries.len()];
        let mut estimated = vec![false; entries.len()];
        let mut span_cursor = 0usize;
        for &(b_start, b_end, stored) in &block_ranges {
            let b_len = b_end.saturating_sub(b_start);
            if b_len == 0 || stored == 0 {
                continue;
            }
            // Spans are in order, so one cursor finds every overlap.
            while span_cursor < spans.len() && spans[span_cursor].2 <= b_start {
                span_cursor += 1;
            }
            let mut overlapping: Vec<(usize, u64)> = Vec::new();
            let mut j = span_cursor;
            while j < spans.len() && spans[j].1 < b_end {
                let (entry, s_start, s_end) = spans[j];
                let lo = s_start.max(b_start);
                let hi = s_end.min(b_end);
                if hi > lo {
                    overlapping.push((entry, hi - lo));
                }
                j += 1;
            }
            let total_overlap: u64 = overlapping.iter().map(|&(_, n)| n).sum();
            if total_overlap == 0 {
                continue;
            }
            let shared = overlapping.len() > 1;
            let mut given = 0u64;
            for (k, &(entry, n)) in overlapping.iter().enumerate() {
                let share = if k + 1 == overlapping.len() {
                    // The last member takes the remainder, so the parts always
                    // sum to the block's stored length.
                    stored.saturating_sub(given)
                } else {
                    ((n as u128 * stored as u128) / total_overlap as u128) as u64
                };
                given += share;
                packed[entry] += share;
                estimated[entry] |= shared;
            }
        }

        let rows: Vec<Row> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| Row {
                index: i,
                name: e.path.clone(),
                kind: e.kind,
                size: match e.kind {
                    EntryKind::File => Some(e.size),
                    _ => None,
                },
                packed: match e.kind {
                    EntryKind::File => Some(if e.dedup { 0 } else { packed[i] }),
                    _ => None,
                },
                packed_is_estimate: estimated[i],
                mtime: e.mtime,
                first_block: e.first_block,
            })
            .collect();

        let files = entries.iter().filter(|e| e.kind == EntryKind::File).count();
        let dirs = entries.iter().filter(|e| e.kind == EntryKind::Dir).count();
        let links = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .count();
        let size_bytes = entries
            .iter()
            .filter(|e| e.kind == EntryKind::File && !e.dedup)
            .map(|e| e.size)
            .sum();
        let packed_bytes = blocks.iter().map(|b| b.stored_len as u64).sum();
        let archive_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);

        let mut view = ArchiveView {
            path: path.to_path_buf(),
            rows,
            version: archive.version(),
            blocks: blocks.len(),
            packed_bytes,
            size_bytes,
            files,
            dirs,
            links,
            archive_bytes,
            sort: (Column::Name, true),
        };
        view.sort_rows(Column::Name, true);
        view
    }

    /// The whole archive's ratio, from the two exact numbers.
    pub fn ratio_text(&self) -> String {
        fmt::ratio(Some(self.size_bytes), Some(self.packed_bytes))
    }

    /// What the status bar says about an open archive: one line, no adjectives.
    pub fn status_line(&self) -> String {
        format!(
            "{} member{}, {} file{}, {} folder{} - {} bytes, packed {}, {}% saved - {} block{} - CAT {}.{}",
            self.rows.len(),
            plural(self.rows.len()),
            self.files,
            plural(self.files),
            self.dirs,
            plural(self.dirs),
            fmt::group(self.size_bytes),
            fmt::group(self.packed_bytes),
            self.ratio_text().trim_end_matches('%'),
            self.blocks,
            plural(self.blocks),
            self.version.0,
            self.version.1,
        )
    }

    /// Sort the rows. Folders first, always: a listing that mixes them is a
    /// listing nobody can read, and every archiver puts them at the top.
    pub fn sort_rows(&mut self, col: Column, ascending: bool) {
        self.sort = (col, ascending);
        self.rows.sort_by(|a, b| {
            let dir = b
                .is_dir()
                .cmp(&a.is_dir())
                .then_with(|| key(a, col).cmp(&key(b, col)));
            if ascending {
                dir
            } else {
                let group = b.is_dir().cmp(&a.is_dir());
                group.then_with(|| key(b, col).cmp(&key(a, col)))
            }
        });
    }

    pub fn row(&self, index: usize) -> Option<&Row> {
        self.rows.iter().find(|r| r.index == index)
    }
}

/// A comparable key per column. Names fold case, which is what a person means
/// by "alphabetical"; sizes and dates compare as numbers.
fn key(row: &Row, col: Column) -> (u8, String) {
    match col {
        Column::Name => (0, row.name.to_lowercase()),
        Column::Size => (0, format!("{:020}", row.size.unwrap_or(0))),
        Column::Packed => (0, format!("{:020}", row.packed.unwrap_or(0))),
        Column::Ratio => (
            0,
            format!(
                "{:08}",
                row.packed
                    .and_then(|p| row.size.map(|s| if s == 0 {
                        0
                    } else {
                        (p * 10_000 / s) as u32
                    }))
                    .unwrap_or(0)
            ),
        ),
        Column::Modified => (0, format!("{:020}", row.mtime)),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, is_dir: bool, size: u64, packed: u64) -> Row {
        Row {
            index: 0,
            name: name.into(),
            kind: if is_dir {
                EntryKind::Dir
            } else {
                EntryKind::File
            },
            size: if is_dir { None } else { Some(size) },
            packed: if is_dir { None } else { Some(packed) },
            packed_is_estimate: false,
            mtime: 0,
            first_block: 0,
        }
    }

    fn view_of(rows: Vec<Row>) -> ArchiveView {
        ArchiveView {
            path: PathBuf::from("x.catzip"),
            rows,
            version: (1, 9),
            blocks: 0,
            packed_bytes: 0,
            size_bytes: 0,
            files: 0,
            dirs: 0,
            links: 0,
            archive_bytes: 0,
            sort: (Column::Name, true),
        }
    }

    #[test]
    fn folders_sort_first_then_names() {
        let mut view = view_of(vec![
            row("b.txt", false, 10, 5),
            row("A.txt", false, 20, 5),
            row("zzz", true, 0, 0),
        ]);
        view.sort_rows(Column::Name, true);
        let names: Vec<&str> = view.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["zzz", "A.txt", "b.txt"]);
        view.sort_rows(Column::Name, false);
        let names: Vec<&str> = view.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["zzz", "b.txt", "A.txt"]);
    }

    #[test]
    fn sorting_by_size_is_numeric_not_lexical() {
        let mut view = view_of(vec![
            row("a", false, 9, 1),
            row("b", false, 100, 1),
            row("c", false, 20, 1),
        ]);
        view.sort_rows(Column::Size, true);
        let sizes: Vec<u64> = view.rows.iter().map(|r| r.size.unwrap()).collect();
        assert_eq!(sizes, [9, 20, 100]);
        view.sort_rows(Column::Size, false);
        let sizes: Vec<u64> = view.rows.iter().map(|r| r.size.unwrap()).collect();
        assert_eq!(sizes, [100, 20, 9]);
    }

    #[test]
    fn a_row_prints_the_five_columns() {
        let mut r = row("a.txt", false, 1_000, 250);
        r.mtime = 1_797_949_620;
        assert_eq!(r.size_text(), "1,000");
        assert_eq!(r.packed_text(), "250");
        assert_eq!(r.ratio_text(), "75%");
        assert_eq!(r.modified_text(), "2026-12-22 14:27");
        let d = row("dir", true, 0, 0);
        assert_eq!(d.size_text(), "");
        assert_eq!(d.ratio_text(), "");
    }
}
