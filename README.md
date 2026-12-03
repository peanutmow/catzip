# CAT — one archive format merged from the earlier format, CAT and the original engine

CAT is a block-based archive with a footer index, per-block checksums, and a
per-block codec chooser. It is the merge of three formats the same author built:
the earlier format (records, dedupe, update economics), CAT (container economics, decode speed,
random access) and the original engine (ratio through LZ + context mixing). The analysis that
justifies every choice is in the notes, the design in
the notes, the byte layout in the notes, and the measured
outcome — including where CAT loses — in the notes, the
dedicated mainstream comparison in the notes,
and the measured improvement round in the notes.
The measured answer to "can CAT beat zpaq, and where does the gap really live?"
is the notes, generated from the benchmark JSONL.

```text
cat compress backup.cat ~/projects -T 8          # balanced (default)
cat compress mid.cat ~/projects --profile mid    # LZ vs CM, 8 MiB blocks: 1.5-5x faster than max
cat compress max.cat ~/projects --profile max    # LZ vs CM per block, smallest archive
cat extract backup.cat -C /restore -T 8
cat extract backup.cat -C /restore projects/src/main.rs   # one member, only its blocks
cat list backup.cat --long
cat test backup.cat
cat info backup.cat
```

## CAT Studio — the desktop app

CAT is not command-line only. `studio/` builds **CAT Studio**, a native window
that drives the same library the CLI drives: compress a tree, browse an
archive's members in a columned list, read one back, extract a selection or the
whole thing, and test it two ways.

![CAT Studio browsing an archive](the earlier notes)

```sh
cd studio
cargo run --release            # opens the window
cargo run --release -- backup.cat        # ...and an archive to browse
cargo run --release -- ~/projects ~/docs # ...with sources for a new archive
```

| | |
|---|---|
| Compress | add files or folders, pick a destination, choose a profile (`fast` … `ultra`), threads, block size, memory budget, dedupe; progress and the resulting ratio land in the status bar |
| Browse | footer index read once: name, size, type, per-entry digest, UTC mtime; filter, sort, folders expand as selectors |
| Read | double-click a member to decode it into a preview pane (text, or a sanitised dump for binary), capped at 1 MiB |
| Extract | the selection, or everything, to a folder of your choice; ticking a folder restores its subtree |
| Test | full decode-and-verify, or storage-only hashing of the stored bytes, as `cat test` does |
| Drag and drop | files or folders onto the window; one `.cat` file opens it instead |
| No shell | the app never builds a command line, so a path or member name cannot become one |

The app is its own package with its own lockfile and target directory
(`studio/Cargo.toml` declares an empty `[workspace]`), because it is the only
part of the repository with dependencies — `eframe`/`egui` for the window,
`rfd` for the native file dialogs. The format crate at the root stays `std`
only and `#![forbid(unsafe_code)]`; `cargo build` there still resolves nothing.

## What it is

| | |
|---|---|
| Container | 24-byte header, metadata before data, 32-byte block headers, footer index (72 bytes), the notes |
| Integrity | XXH64 of every block's **stored** bytes, checked before decode; XXH64 per entry; CRC32C on every header/footer; XXH64 over metadata and index |
| Codecs | 0 store, 1 fast token stream, 2 LZ77 + optimal parse + range coder, 3 context mixing (mid and max profiles), 4 PAQ-class model (`ultra` profile, prose blocks of 8 MiB or more) |
| Filters | x86 BCJ (self-verified, sample-gated); CSV columnar transform implemented but not selected — it did not pay (see the report) |
| Dedupe | whole-file, by size + XXH64 |
| History | `max` lane: a block may decode against its predecessor as a dictionary (format 1.1, `HISTORY` feature); blocks that do not pay stay independent |
| Profiles | `fast` (1 MiB blocks), `balanced` (4 MiB), `mid` (8 MiB, speed-first), `max` (32 MiB, ratio-first: the CM lane also takes executable blocks, which is worth +11.6 % on a binaries corpus), `ultra` (`max` with 32 MiB blocks pinned and the PAQ lane on prose) |
| Threads | block pool for compression and decompression; archives byte-identical at any thread count |
| Extraction disk | output only: no temp copy of the archive, no second copy of the output |
| Random access | footer → index → entry's block run; `list` reads metadata only |
| Dependencies | none: `std` only, `#![forbid(unsafe_code)]` |
| Platform | Windows and POSIX; symlinks need Developer Mode on Windows |

## Build and test

```sh
cargo build --release       # target/release/cat
cargo test --release        # unit + round-trip + corruption + fuzz smoke
CAT_FUZZ_ITERS=20000 cargo test --release --test fuzz_decoder -- --ignored --nocapture
```

The fuzz target is a deterministic in-tree mutation fuzzer (xorshift-driven byte
flips, splices, truncations and appends) rather than a libFuzzer harness, because
the project has no external dependencies. It checks the only contract that matters
for a decoder: a mutated archive opens and verifies, or fails with an error — never
a panic, a hang, or wrong bytes that pass the digest.

## Status, honestly

This is a research-grade format, not a product. The container is at 1.1: 1.0 plus
an optional cross-block history on the `max` lane, which took the snapshot corpus
from 27.554 to 48.814 and is refused by a 1.0 reader rather than misread. There is
no encryption, no in-place update and no content-defined cut.
The codec engines are adapted from the original engine (see the notes). The fast
profile is the competitive lane: it is the fastest compressing tool on 9 of 12
benchmark corpora and the fastest extractor on 10. `--profile max` is the ratio
lane and is the smallest non-zpaq archive on 8 of 12 corpora, but zpaq -m5 is
smaller everywhere it was measured and 7-Zip still wins on binaries, media and
versioned. Do not put data you cannot lose into it.

## Repository layout

```text
src/archive/     container: format, entry, index, writer, reader, pathsafe
src/codec/       the per-block chooser and profile table
src/lz, src/cm, src/fast, src/filters, src/rc, src/varint   the original engine's engines, adapted
src/records.rs   CSV columnar transform (measured, not yet selected)
studio/          CAT Studio, the desktop app (its own package and workspace)
benchmarks           measurement harness and the raw results it produced
tests           round-trip, determinism, corruption, random access, fuzzing
the format specification          the normative format
```
