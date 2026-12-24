<div align="center">

# CAT

**The archive format that picks the right codec for every block.**

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue?style=flat-square)](LICENSE)
[![Rust 1.82+](https://img.shields.io/badge/Rust-1.82%2B-orange?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-4c1?style=flat-square)
[![Latest release](https://img.shields.io/github/v/release/peanutmow/catzip?style=flat-square)](https://github.com/peanutmow/catzip/releases/latest)
[![npm](https://img.shields.io/npm/v/catzip?style=flat-square&logo=npm)](https://www.npmjs.com/package/catzip)
[![CI](https://img.shields.io/github/actions/workflow/status/peanutmow/catzip/ci.yml?style=flat-square&label=CI)](https://github.com/peanutmow/catzip/actions/workflows/ci.yml)
[![Release workflow](https://img.shields.io/github/actions/workflow/status/peanutmow/catzip/release.yml?style=flat-square&label=release)](https://github.com/peanutmow/catzip/actions/workflows/release.yml)
[![Website](https://img.shields.io/badge/website-cat.alicemow.org-blueviolet?style=flat-square)](https://cat.alicemow.org)

[![Download for Windows](https://img.shields.io/badge/Download-Windows%20x64-0078D6?style=for-the-badge)](https://github.com/peanutmow/catzip/releases/latest/download/catzip-windows-x64.zip)
[![Download for Linux](https://img.shields.io/badge/Download-Linux%20x64-FCC624?style=for-the-badge)](https://github.com/peanutmow/catzip/releases/latest/download/catzip-linux-x64.tar.gz)

[Releases](https://github.com/peanutmow/catzip/releases) · [Website](https://cat.alicemow.org) · [Source](https://github.com/peanutmow/catzip) · [License](LICENSE)

</div>

## Why CAT?

Most archivers make one compression decision for the whole job: either a fast LZ
codec that gives up ratio, or a heavy context-mixing coder that is slow and hard
to seek through. CAT avoids that trade-off by splitting input into independent
blocks, **trying several compression methods per block, and keeping whichever
produces the smallest payload**.

CAT is built around three goals: the best codec choice for every block, fast
random access to archived content, and archives that can be verified and
repaired.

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

## Benchmarks

Full tables, methodology, and caveats are in [BENCHMARKS.md](BENCHMARKS.md); raw rows are in [benchmarks/](benchmarks/).

Pooled over nine corpora (315.84 MiB), AMD Ryzen 9 5900X, 24 threads:

| profile | ratio | pack MB/s | extract MB/s |
|---|---:|---:|---:|
| `fastest` | 2.39 | 722.63 | 168.97 |
| `extra fast` | 4.21 | 145.56 | 169.09 |
| `fast` | 4.56 | 56.79 | 129.71 |
| `balanced` | 5.25 | 12.63 | 109.63 |
| `medium` | 6.21 | 3.98 | 4.46 |
| `high` | 6.33 | 3.57 | 4.01 |
| `extra high` | 6.65 | 1.37 | 2.17 |
| `max` | 7.25 | 0.05 | 0.32 |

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

Prebuilt `catzip` binaries for **Windows, macOS, and Linux** on **x64 and ARM64**
are attached to every [GitHub release](https://github.com/peanutmow/catzip/releases/latest):

| Platform | Architecture | Download |
|---|---|---|
| Windows | x64 | [catzip-windows-x64.zip](https://github.com/peanutmow/catzip/releases/latest/download/catzip-windows-x64.zip) |
| Windows | ARM64 | [catzip-windows-arm64.zip](https://github.com/peanutmow/catzip/releases/latest/download/catzip-windows-arm64.zip) |
| Linux | x64 | [catzip-linux-x64.tar.gz](https://github.com/peanutmow/catzip/releases/latest/download/catzip-linux-x64.tar.gz) |
| Linux | ARM64 | [catzip-linux-arm64.tar.gz](https://github.com/peanutmow/catzip/releases/latest/download/catzip-linux-arm64.tar.gz) |
| macOS | x64 | [catzip-macos-x64.tar.gz](https://github.com/peanutmow/catzip/releases/latest/download/catzip-macos-x64.tar.gz) |
| macOS | ARM64 | [catzip-macos-arm64.tar.gz](https://github.com/peanutmow/catzip/releases/latest/download/catzip-macos-arm64.tar.gz) |

These release archives contain `catzip`, the command-line tool and library CLI.
CAT Studio is the separate graphical app and is not part of these archives.

Each release also includes a [SHA256SUMS](https://github.com/peanutmow/catzip/releases/latest/download/SHA256SUMS)
file. The website also hosts the original 0.1.0 archives; GitHub Releases is
the canonical download location for new versions.

The CLI is also available on npm for Windows, macOS, and Linux on x64 and ARM64:

```sh
npm install -g catzip
```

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

### Publishing a release

Tag a commit and push the tag:

```sh
git tag v0.1.3
git push origin v0.1.3
```

The `release` workflow runs the tests on Windows, macOS, and Linux, builds
`catzip` for x64 and ARM64, creates the archives and `SHA256SUMS`, and publishes
them on [GitHub Releases](https://github.com/peanutmow/catzip/releases).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for
build, test, and compatibility notes. Report security problems privately as
described in [SECURITY.md](SECURITY.md).

## License

CAT and `catzip` are free software under the **GNU Affero General Public License,
version 3 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE).

Third-party notices for the bundled UI icons are in [NOTICE.md](NOTICE.md).
