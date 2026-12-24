<div align="center">

# CAT

**The archive format that picks the right codec for every block.**

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue?style=flat-square)](LICENSE)
[![Rust 1.82+](https://img.shields.io/badge/Rust-1.82%2B-orange?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-4c1?style=flat-square)
[![Website](https://img.shields.io/badge/website-cat.alicemow.org-blueviolet?style=flat-square)](https://cat.alicemow.org)

[![Download for Windows](https://img.shields.io/badge/Download-Windows%20x64-0078D6?style=for-the-badge)](https://cat.alicemow.org/downloads/catzip-0.1.0-windows-x64.zip)
[![Download for Linux](https://img.shields.io/badge/Download-Linux%20x64-FCC624?style=for-the-badge)](https://cat.alicemow.org/downloads/catzip-0.1.0-linux-x64.tar.gz)

[Website](https://cat.alicemow.org) · [Source](https://github.com/peanutmow/catzip) · [License](LICENSE)

</div>

## Why CAT?

Most archivers make one compression decision for the whole job: either a fast LZ
codec that gives up ratio, or a heavy context-mixing coder that is slow and hard
to seek through. CAT avoids that trade-off by splitting input into independent
blocks, **trying several compression methods per block, and keeping whichever
produces the smallest payload**.

CAT merges ideas from three earlier formats by the same author — **the earlier format** (dedupe
and update economics), **CAT** (random-access container design) and **the original engine**
(LZ and context-mixing engines) — into one format and one `catzip` command.

## What makes catzip different

| | |
|---|---|
| **Per-block best-of** | Each block can use store, an LZ4-style fast token stream, LZ77 with an optimal parse and range coder, PAQ/lpaq-style context mixing, or a heavier PAQ-class model. The smallest result wins. |
| **Fast and dense in one tool** | Eight profiles from `fastest` to `max`: a throughput lane for quick work and a ratio lane that reaches PAQ-class compression, all decoded by the same reader. |
| **Random access** | A footer index lets `list` read metadata only, and lets `extract` decode just the blocks belonging to the members you asked for. |
| **Integrity first** | Per-block XXH64 is checked before decoding; headers and the index carry CRC32C checks; decoded block digests are verified before any restored bytes are written. |
| **Built for backup data** | Whole-file dedupe, content-defined chunk dedupe, cross-block history, delta transforms, and content-aware filters (x86 BCJ, CSV columnar, text, container replay). |
| **Repairable** | Optional XOR parity records (`--recovery N`) let `catzip repair` verify, or rebuild a damaged shard into a fixed copy. |
| **Small and portable** | The core crate has no external dependencies and is `std`-only; the same code builds on Windows and Linux. |
| **Native desktop app** | CAT Studio provides the same operations through a native Windows (Win32) or Linux (GTK 3) interface without shelling out. |

## Quick start

```sh
# compress a folder (balanced is the default profile)
catzip compress backup.catzip ~/projects -T 8

# list, test, inspect
catzip list backup.catzip --long
catzip test backup.catzip
catzip info backup.catzip

# restore everything, or just one member
catzip extract backup.catzip -C ./restore -T 8
catzip extract backup.catzip -C ./restore projects/src/main.rs

# maximum compression, with recovery records
catzip compress max.catzip ~/projects --profile max --recovery 32
```

Profiles, fastest to smallest: `fastest`, `extra fast`, `fast`, `balanced`
(default), `medium`, `high`, `extra high`, `max`.

Run `catzip --help` or `catzip <command> --help` for every flag.

## Download

Prebuilt `catzip` binaries for **Windows x64** and **Linux x64** are available
from [cat.alicemow.org](https://cat.alicemow.org):

| Platform | Download |
|---|---|
| Windows x64 | [catzip-0.1.0-windows-x64.zip](https://cat.alicemow.org/downloads/catzip-0.1.0-windows-x64.zip) |
| Linux x64 | [catzip-0.1.0-linux-x64.tar.gz](https://cat.alicemow.org/downloads/catzip-0.1.0-linux-x64.tar.gz) |

Checksums are published in [SHA256SUMS](https://cat.alicemow.org/downloads/SHA256SUMS).

<details>
<summary>SHA-256 checksums for 0.1.0</summary>

```text
7009bc894647d8c005c8fcad9dc183102cadcc61a6537d2675182bc8e156f7f1  catzip-0.1.0-windows-x64.zip
7d704604ca5612c191454d86873c2a4b9dca3eaf7518692941fd4269d39045f8  catzip-0.1.0-linux-x64.tar.gz
```

</details>

## Build from source

Requires Rust 1.82 or newer.

```sh
cargo build --release    # -> target/release/catzip
cargo test --release
```

CAT Studio lives in three small Cargo workspaces that link the root crate by
path:

```sh
cd studio/win   && cargo build --release    # Windows x64
cd studio/linux && cargo build --release    # Linux x64, needs GTK 3 development libraries
```

## License

CAT and `catzip` are free software under the **GNU Affero General Public License,
version 3 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE).

The the original codec engines remain available under `MIT OR Apache-2.0`; see
the notes and [LICENSES/](LICENSES/) for provenance and third-party
notices.
