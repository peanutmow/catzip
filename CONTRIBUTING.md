# Contributing

Thanks for taking a look at CAT. Bug reports, compatibility findings, and focused
pull requests are welcome.

## Before you start

- Search existing issues first. For a large change, open an issue before writing
  a lot of code.
- For security problems, follow [SECURITY.md](SECURITY.md) instead of opening a
  public issue.
- Keep the root `catformat` crate dependency-free and `std`-only. It is the
  archive library and `catzip` CLI; CAT Studio lives in its own workspaces.

## Build and test

Requires Rust 1.82 or newer.

```sh
cargo fmt --check
cargo test --release --locked
cargo clippy --release --all-targets
cargo build --release --locked --bin catzip
```

CAT Studio has one workspace per platform:

```sh
cd studio/win   && cargo build --release
cd studio/linux && cargo build --release    # needs GTK 3 development libraries
```

CI runs the root test suite on Windows, macOS, and Linux for x64 and ARM64,
checks formatting, lints the core and Studio crates, and builds CAT Studio
where its platform toolkit is available.

## Windows code signing

The release workflow Authenticode-signs both Windows executables when these
repository secrets are configured:

- `WINDOWS_CERTIFICATE` — the base64-encoded PFX for a publicly trusted
  code-signing certificate
- `WINDOWS_CERTIFICATE_PASSWORD` — the PFX password

The workflow signs with SHA-256, uses a DigiCert timestamp, and fails if
`Get-AuthenticodeSignature` does not report `Valid`. Without the secrets, the
workflow skips signing and produces unsigned binaries.

## Pull requests

- Keep a pull request focused, and describe what changed and how you tested it.
- New behavior should come with a test or a reproducible before/after example.
- Do not silently change the archive format. A reader that predates a new feature
  must refuse an archive it cannot decode, not misread it. Say so in the PR when
  a change affects compatibility.
- Update `README.md` or `CHANGELOG.md` when user-visible behavior changes.

## License

By contributing, you agree that your contribution is licensed under the GNU
Affero General Public License, version 3 only (`AGPL-3.0-only`), the same license
as the project.
