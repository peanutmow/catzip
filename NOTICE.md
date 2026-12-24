# Provenance and licensing

CAT is a merge of three formats written by the same author: the earlier format, CAT and the original engine.
This file records what was carried over as code, what came from the other
formats as an idea, and what is new here.

## Code adapted from the original engine

The codec engines under `src/lz/`, `src/cm.rs`, `src/fast.rs`, `src/filters.rs`,
`src/rc.rs`, `src/varint.rs`, `src/stats.rs` and `src/error.rs` are adapted from
the original engine's `codec` crate (commit `2940d9f`), which is licensed `MIT OR Apache-2.0`.
The container-facing `api.rs` and `detect.rs` were not carried over; `Error`
gained an `Io` variant. The per-profile parameter sets in `src/codec/mod.rs` are
new.

## Ideas carried over, no code

- From the earlier format: BCJ as a self-verified pre-filter; the columnar CSV transform; per-entry
  truncated content digests; whole-file dedupe by size and digest.
- From CAT: metadata before data; a footer index with block descriptors; per-block
  XXH64 over stored bytes; block independence as the parallel unit.
- From the original engine: checksum-before-decode; best-of-per-block codec choice; the CM lane
  for text and records; manifest/digest framing.

## New in this project

`src/archive/` (container: writer, reader, entry, index, format, pathsafe),
`src/codec/mod.rs` (the chooser), `src/records.rs` (the CSV transform),
`src/xxh64.rs` and `src/crc32.rs` (written from their published specifications),
the CLI, the tests, the Studio applications and their shared core.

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
