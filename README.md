# CAT

CAT is a block-based archive format and compressor. `catzip` is its command-line
tool and library; CAT Studio is the desktop front end.

The codec engines (`src/lz/`, `src/cm.rs`, `src/fast.rs`, `src/filters.rs`,
`src/rc.rs`, `src/varint.rs`, `src/stats.rs`, `src/error.rs`) are adapted from
the original engine. See the notes for provenance and third-party notices.

## Build

Requires Rust 1.82 or newer.

```sh
cargo build --release          # target/release/catzip
cargo test --release           # library and CLI tests
```

The crate has no external dependencies when building `catzip`.

### CAT Studio

CAT Studio is three separate Cargo workspaces that link the root crate by path:

```sh
cd studio/win   && cargo build --release   # Windows (Win32, no extra crates)
cd studio/linux && cargo build --release   # Linux (GTK 3 development libraries required)
```

The shared UI-independent core is in `studio/core`.

## Usage

```text
catzip compress archive.catzip PATH... [--profile NAME] [-T N]
catzip extract archive.catzip -C DIR [MEMBER...]
catzip list archive.catzip [--long]
catzip test archive.catzip
catzip info archive.catzip
catzip repair archive.catzip [-o FIXED.catzip]
```

Profiles, from fastest to smallest: `fastest`, `extra fast`, `fast`, `balanced`
(default), `medium`, `high`, `extra high`, `max`.

## License

CAT and `catzip` are licensed under the GNU Affero General Public License,
version 3 only (`AGPL-3.0-only`). See [`LICENSE`](LICENSE). The the original
engines remain available under `MIT OR Apache-2.0`; see the notes
and [`LICENSES/`](LICENSES/).
