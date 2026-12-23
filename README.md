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
catzip compress backup.catzip ~/projects -T 8          # balanced (default)
catzip compress quick.catzip ~/projects --profile fastest   # the throughput lane: no entropy stage
catzip compress high.catzip ~/projects --profile high  # LZ vs CM, 8 MiB blocks: 1.5-5x faster than extra high
catzip compress "extra high.catzip" ~/projects --profile "extra high"  # LZ vs CM per block
catzip compress max.catzip ~/projects --profile max    # every candidate, PAQ included: smallest archive
catzip extract backup.catzip -C /restore -T 8
catzip extract backup.catzip -C /restore projects/src/main.rs   # one member, only its blocks
catzip list backup.catzip --long
catzip test backup.catzip
catzip info backup.catzip
catzip repair backup.catzip                    # check parity: list the damaged blocks
catzip repair backup.catzip -o fixed.catzip       # rebuild one damaged shard per group into a copy
catzip compress guarded.catzip ~/projects --recovery 32   # one XOR parity record per 32 blocks
```

While `compress`, `extract` or `test` runs it shows a live status line on **stderr**
when stderr is a terminal: percent when a total is known, bytes done, average rate,
elapsed time and ETA. A slow single block is not a spinner: the CM and PAQ encoders
report every 1024 bytes of a candidate pass and the line moves inside that block;
`bytes_done` includes the in-flight blocks' credited share, while `blocks_done` counts
only finished ones. The initial scan still shows a spinner and elapsed time instead of
a frozen 0% bar. The two-layout `max` probe averages its concurrent passes into the
same line. `--progress` forces the line when stderr is piped or redirected (one plain
line per second rather than carriage returns), and `--no-progress` turns it off. Normal
output on stdout is unchanged, and a piped run prints no progress unless asked.

`--huff`, `--wide`, `--rans` and `--blocks` exist for measurement and are off by
default; `catzip --help` lists every flag it documents and its measured cost.
`--depth` and `--hash-bits` are parsed too, but they are not in the help text and
nothing measured is claimed for them - except that `--hash-bits` is live at
`fastest`, where it sets the method-15 table width the profile sizes for itself
(`FASTEST_HASH_BITS`); until round 19 that value reached nothing and the flag did
nothing at all there.

## CAT Studio — the desktop app

CAT is not command-line only. `studio/` builds **CAT Studio**, a native window
that drives the same library the CLI drives: compress a tree, browse an
archive's members in a columned list, read one back, extract a selection or the
whole thing, and test it two ways.

![CAT Studio browsing an archive](the earlier notes)

```sh
cd studio
cargo run --release            # opens the window
cargo run --release -- backup.catzip        # ...and an archive to browse
cargo run --release -- ~/projects ~/docs # ...with sources for a new archive
```

| | |
|---|---|
| Compress | add files or folders, pick a destination, choose a profile (`fastest` … `max`), threads, block size, memory budget, dedupe; progress and the resulting ratio land in the status bar |
| Browse | footer index read once: name, size, type, per-entry digest, UTC mtime; filter, sort, folders expand as selectors |
| Read | double-click a member to decode it into a preview pane (text, or a sanitised dump for binary), capped at 1 MiB |
| Extract | the selection, or everything, to a folder of your choice; ticking a folder restores its subtree |
| Test | full decode-and-verify, or storage-only hashing of the stored bytes, as `catzip test` does |
| Drag and drop | files or folders onto the window; one `.catzip` file opens it instead |
| No shell | the app never builds a command line, so a path or member name cannot become one |

The app is its own package with its own lockfile and target directory
(`studio/Cargo.toml` declares an empty `[workspace]`), because it is the only
part of the repository with dependencies — `eframe`/`egui` for the window,
`rfd` for the native file dialogs. The format crate at the root stays `std`
only and `#![deny(unsafe_code)]` - one `#[allow(unsafe_code)]` sits on the CM prefetch
hint (`_mm_prefetch`, a no-op off x86-64) and nothing else is `unsafe`; `cargo build`
there still resolves nothing.

## What it is

| | |
|---|---|
| Container | 24-byte header, metadata before data, 32-byte block headers, footer index (72 bytes), the notes |
| Integrity | XXH64 of every block's **stored** bytes, checked before decode; XXH64 per entry; CRC32C on every header/footer; XXH64 over metadata and index |
| Codecs | 0 store, 1 fast token stream, 2 LZ77 + optimal parse + range coder, 3 context mixing (`high`, `extra high` and `max`), 4 PAQ-class model (`max` on every block of 4 MiB or more, and `extra high` on a line-dense text trial) |
| Filters | x86 BCJ (self-verified, sample-gated), `BCJ2` (id 9) and `BCJ3` (id 10) — the x86-64 displacement converters, which `max` prices against each other on executable blocks — plus the snapshot XOR (id 6) on near-copy blocks at every ratio profile, the CSV columnar transform (id 7) on tabular blocks at `extra fast`/`balanced`, the reversible text transform (id 12) on text blocks and the container replay (id 11) on blocks that carry a deflate stream or a GIF, both of which `max` codes both ways and keeps only where the payload is smaller; delta-2/4 and `up` are implemented and gated but no probe selects them |
| Filters | x86 BCJ (self-verified, sample-gated) and the snapshot XOR (id 6) on near-copy blocks at every ratio profile; the CSV columnar transform (id 7) on tabular blocks at `extra fast`/`balanced`; delta-2/4 and `up` are implemented and gated but no probe selects them |
| Dedupe | whole-file, by size + XXH64; content-defined chunk dedupe (`--dedupe-chunks`, format 1.5) stores each repeated stretch once and is **on by default at `balanced` and at `max`** (`--no-dedupe-chunks` turns it off, `--dedupe-chunks` forces it on in every profile) — re-measured against the coders that ship now: an eight-version series the coder cannot compress itself is −50.96 % at `balanced` and −50.97 % at `max`; a *compressible* eight-version text series is +165 B at `balanced` (LZ was already coding the repeats) but **−24.46 %** at `max`, where the CM lane does not reach long-range repeats, which is why round 22 put `max` on the same gate; on the bench corpora it removes 0.00–1.10 % of the stream and is declined, so every one of them packs byte-identically with and without it (GOAL_LOG round 22) |
| History | ratio profiles (`high`, `extra high`, `max`): a block may decode against its predecessor as a dictionary (format 1.1, `HISTORY` feature); blocks that do not pay stay independent |
| Metadata | front-coded entry records (1.3), the whole region packed as one codec payload when that is smaller (1.4), and an optional unpacked copy (`--meta-copy`) so a damaged region does not lose the listing |
| Block plan | one block per member only when at most 64 members carry a mixed file set with a median of 1 MiB or more, and only at `high`/`extra high`/`max`; otherwise solid blocks of the profile's size; `--group-by-type` lays the payload out by member type instead of by path (re-measured: −1.0 % on Canterbury, −0.3 % on a 1,554-file tree at `balanced`, but +2.2 % on a binaries corpus at `extra high`, so it stays off) |
| Word transform | `--words` replaces each repeated word with a one- or two-byte code in front of the `extra fast` and `balanced` lanes and keeps the smaller payload, so it cannot lose ratio: at `extra fast` −12.0 % on logs, −10.8 % on csv, −7.6 % on json, −4.6 % on a many-file tree, −3.6 % on enwik8, −2.1 % on Canterbury; at `balanced` −13.5 % on csv, −10.9 % on logs, −8.5 % on json. It is **on by default** — every block at `extra fast`, the blocks it collapses at `balanced` — costing +80 to +180 % pack time on text, and `--no-words` turns it off |
| Profiles | `fastest` (256 KiB blocks: the token stream at one hash probe per position with no entropy stage, no filter, no word transform, no history and no second candidate — codec 1 method 3, which every reader since 1.0 already decodes. It is the only profile that sells throughput instead of size: 2.8x `extra fast`'s pack and 1.5x its extract, at 0.6x its ratio), `extra fast` (1 MiB blocks), `fast` (8 MiB, `balanced`'s lane with a cheap hash-chain parse), `balanced` (8 MiB), `medium` (8 MiB, `high`'s model with a 24-bit table cap), `high` (8 MiB, speed-first), `extra high` (32 MiB ceiling, 8 MiB in practice: the writer's speed floor holds it there on every corpus, ratio-first: the CM lane also takes executable blocks, which is worth +11.6 % on a binaries corpus), `max` (`extra high` plus 64 MiB blocks, and - when the geometry is left automatic and the input is above 8 MiB and at most 128 MiB - a second pack at 8 MiB with the smaller archive kept: that pass is worth 33.0 % on a version series and nothing measurable on a single framing file, and the two passes run concurrently (`-b` fixes one geometry and one pass); the PAQ lane runs beside the CM lane on prose and executables) |
| Threads | block pool for compression and decompression; `-T` is a scheduling knob only — the block plan follows the machine's core count, so an archive is byte-identical at any thread count (`-b`/`--blocks`/`-l` fix the geometry outright). Extraction pipelines the decode of the next block chunk against the write of the current one |
| Extraction disk | output only: no temp copy of the archive, no second copy of the output |
| Random access | footer → index → entry's block run; `list` reads metadata only |
| Recovery | `--recovery N` writes one XOR parity record per N blocks, so one damaged 16 KiB shard per group can be rebuilt; `catzip repair` lists the damaged blocks and `catzip repair -o` rebuilds them into a copy (the one path that writes a second archive) |
| Dependencies | none: `std` only, `#![deny(unsafe_code)]` (one `#[allow(unsafe_code)]`: the CM prefetch hint) |
| Platform | Windows and POSIX; symlinks need Developer Mode on Windows |

## Build and test

```sh
cargo build --release       # target/release/catzip
cargo test --release        # 859 tests: unit + round-trip + corruption + fuzz smoke

CAT_FUZZ_ITERS=20000 cargo test --release --test fuzz_decoder -- --ignored --nocapture
cargo test --release --features stats --test fast_work   # 1 more: counted work, not time
```

The fuzz target is a deterministic in-tree mutation fuzzer (xorshift-driven byte
flips, splices, truncations and appends) rather than a libFuzzer harness, because
the project has no external dependencies. It checks the only contract that matters
for a decoder: a mutated archive opens and verifies, or fails with an error — never
a panic, a hang, or wrong bytes that pass the digest.

## What the recent rounds changed

Round 23's ratio lane is `binaries`: after filter 10 the CM coder saw the post-BCJ3 bytes as an
undifferentiated stream, and **method 97** gives it a *causal x86-64 length sweep* as one more
context - eight instruction roles (prefix / opcode / ModRM / SIB / displacement / immediate)
derived from the bytes the decoder already has, so nothing travels in the archive and a block
that is not code pays nothing. On seven 1 MiB slices of `cargo.exe` the three inputs that ship
are worth **-2.852 %** pooled; the fourth, a section-boundary class, is **-0.121 %** alone and
**-0.004 %** on top of them and is refused with that number. `the measurement log` §139 has the
series, including the 0.247 % -> 0.011 % defect in the sweep itself that was worth a third of
the feature's measured value.

Round 88 audited the ratio lane end to end: on the seven benchmark corpora **every `max`
archive is byte-for-byte what it was**, and the seven packs together go **2,132.3 s -> 1,243.2 s
(-41.7 %)** - smallfiles -47.7 %, csv -44.4 %, tree -43.8 %, versioned -43.5 %, json -40.9 %,
binaries -21.1 %. `extra high` and `high` are **-29.0 %** (249.25 s -> 177.07 s across the same corpora,
archives identical). None of that came from a new model: it came from running the candidate
passes that were already there at the same time instead of in series, and from running the two
`max` geometry passes side by side. Extraction is unchanged, because the bytes are unchanged.

The same rounds also kept a negative on the record rather than a quiet revert: putting the primed
pass into the thread scope costs **+11.5 to +38.1 %** (`an earlier benchmark`),
because a fifth live 2^27 table per block narrows the block pool. the earlier notes §2.71-2.78 and
`the measurement log` §63-70 have every number; `an earlier benchmark` is the standing table of
all five profiles against the published formats, with an `epoch` column for when each row was
measured.

## Status, honestly

This is a research-grade format, not a product. The container is at **1.13**: 1.0 plus
cross-block history (1.1), the PAQ lane (1.2), front-coded metadata (1.3), a packed
metadata region (1.4), the chunk map (1.5), anchor history (1.6), Windows device names
(1.7), one digest per file member (1.8) and, at 1.9, one XXH64 per block over its
decoded bytes, a 12-byte block header (`LEAN_BLOCKS`) and a `dedup` entry that names
the entry it reuses; 1.10 adds filter 9 (`BCJ2`), the x86-64 displacement converter,
and 1.11 filter 10 (`BCJ3`), the same converter widened to the `0F`-prefixed opcode
class; a `max` archive declares whichever of the two a block took with the `BCJ2`
or `BCJ3` feature bit. 1.12 adds a *container* field rather than a filter: block flag
bit2 (`DEFLATE`) says the block's stored bytes start with an LEB128 varint giving the
length its payload is *transformed* to, which is what a filter that changes the payload's
length needs, because `raw_len` is the length the filter hands back, not the length the codec
produces. `stored_len` includes the varint, so the framing and the stored digest are
unchanged, and 1.12 is raised only where the bit is declared (a streamed `max`, or a block
that carries the filter) instead of being stamped on everything the way 1.9-1.11 were. Its
own user is filter 11 (`REPLAY`), the container replay: one walk restates every deflate stream
in a block (zip members, a PNG's `IDAT` runs, a gzip body) and every GIF LZW code stream as
symbols and pixels in one container, the inverse rebuilds the block from it byte for byte, and
`max` codes both forms with the whole ladder and keeps the id only where the shipped payload
is strictly smaller - `media` 10,150,592 -> 9,890,536 B (-2.56 %), every other corpus
byte-identical. 1.13 is the same flag's second user, on the other side of `raw_len`: filter 12
(`TEXT`) puts a reversible word-dictionary transform in front of the ratio lane, so its
blocks set block flag bit2 and declare `TEXT` (and `DEFLATE`, which gates the flag) at the
header. It is
offered at `max` only, and only on a block whose wordiness sample says it is text, so
nothing else in an archive moves - an archive that carries no text block is byte-identical
to the 1.12 writer's. Each of those is declared in `required_features` or by a required
record kind, so a reader that predates it refuses such an archive instead of misreading
it — the cross-block history of 1.1 alone took the snapshot corpus from 27.554 to
48.814. Payload *method* ids move without a version bump, because they are inside a block and
a reader that predates one refuses that block ("unknown cm method byte") rather than
mis-decoding it: method 101 (`the measurement log` §151) is the newest. There is no encryption and
no in-place update.
The codec engines are adapted from the original engine (see the notes). The extra fast
profile is the competitive lane: it is the fastest compressing tool on 8 of 12
benchmark corpora and the fastest extractor on 10. `--profile "extra high"` is the ratio
lane and is the smallest non-zpaq archive on nine of the twelve corpora, but zpaq -m5 is
smaller everywhere it was measured (10 of the 12) and 7-Zip still wins on binaries
and media (the earlier format ties `random`). Do not put data you cannot lose into it.

## License

CAT and `catzip` are free software under the **GNU Affero General Public License,
version 3 only** (`AGPL-3.0-only`). See [`LICENSE`](LICENSE). The codec engines
adapted from the original engine remain available under `MIT OR Apache-2.0`; their notices and
license texts are in the notes and [`LICENSES/`](LICENSES/).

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
