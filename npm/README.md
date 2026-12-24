# catzip

The npm launcher for **CAT**, a block-based archive format and CLI that picks
the right codec for every block.

```sh
npm install -g catzip
catzip --help
```

During installation the package downloads the official `catzip` binary for
Windows, macOS, or Linux on x64 or ARM64 from the matching GitHub release,
verifies it against the release's `SHA256SUMS`, and places it beside the
launcher.

Requires Node.js 18 or newer. Other platforms are not supported by this package;
use a release archive or build from source instead.

- Project and source: https://github.com/peanutmow/catzip
- Releases: https://github.com/peanutmow/catzip/releases
- Website: https://cat.alicemow.org
- License: AGPL-3.0-only (see `LICENSE`; third-party notices are in `NOTICE.md`)
