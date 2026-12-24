# Provenance and licensing

CAT is a merge of three formats the same author wrote: the earlier format (`the earlier format/`), CAT
(`Documents/cat`) and the original engine (`the earlier experiments/`). This file records exactly what was
carried over as code, what was carried over as a *measured idea*, and what is new.

## Code adapted from the original engine

The codec engines under `src/lz/`, `src/cm.rs`, `src/fast.rs`, `src/filters.rs`,
`src/rc.rs`, `src/varint.rs`, `src/stats.rs` and `src/error.rs` are adapted from
the original engine's `codec` crate (`the earlier experiments/codec`, commit `2940d9f`), which is licensed
MIT OR Apache-2.0. Adaptations: the container-facing `api.rs` and `detect.rs` were
not carried over; `Error` gained an `Io` variant; the per-profile parameter sets
in `src/codec/mod.rs` are new and were chosen by measurement (see `the design notes` §2).

Why these engines: they are the only ones of the three formats that beat the best
mainstream tool on any corpus (text 4.278 vs 7-Zip's 4.032, CSV 8.596 vs xz's
5.980, JSON 10.186 vs xz's 8.001), and the measurements are in `the design notes`.

## Documents the adapted code cites

The engines came with citations to the original engine's own documents, which are **not** in this
repository and are named as the original engine's wherever they appear in a comment: `the contract`
(the decoder contract - bounded reads, a platform-independent choice, method-byte
stability, the decode-speed floor), `notes` (the original engine's round log),
`the profile notes`, `the report` and `the bibliography`. A citation to one of
those points at the vendored commit `2940d9f`, not at a missing file here; the
measurement *this* repository owns is in the earlier notes.

## Ideas carried over, no code

From the earlier format: BCJ as a self-verified pre-filter; the columnar CSV transform (the idea
and its invert-and-compare safety rule; the implementation in `src/records.rs` is
new, and measurements showed it does not yet pay — see `the report`); per-entry
truncated content digests; whole-file dedupe by size and digest.

From CAT: metadata before data, a footer index with block descriptors, per-block
XXH64 over stored bytes, and block independence as the parallel unit.

From the original engine: checksum-before-decode, the best-of-per-block codec choice, the CM lane
for text/records, and the manifest/digest framing.

## New in this repository

`src/archive/` (container: writer, reader, entry, index, format, pathsafe),
`src/codec/mod.rs` (the chooser), `src/records.rs` (the CSV transform), `src/xxh64.rs`
and `src/crc32.rs` (both written here from their published specifications and
checked against published vectors), the CLI, the tests, the fuzzer, the benchmark
harness and the documents.

## Licensing

The project is licensed under the GNU Affero General Public License, version 3
only (`AGPL-3.0-only`). The full license text is in [`LICENSE`](LICENSE).

The the original engines listed above remain available from their original
authors under `MIT OR Apache-2.0`. Those license texts are kept verbatim in
[`LICENSES/MIT.txt`](LICENSES/MIT.txt) and
[`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt); their copyright and
permission notices apply to the adapted files and must be preserved when those
files are redistributed.

## Third-party assets

The program icons under `studio/win/assets/icons/` are rasterised from
[Lucide](https://lucide.dev) glyphs (ISC License; some Feather-derived glyphs
are MIT). The full notice is
[`studio/win/assets/icons/NOTICE.txt`](studio/win/assets/icons/NOTICE.txt).
