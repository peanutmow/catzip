# Benchmarks

Results from the CAT 0.1.x benchmark sweep on **23 December 2026**.

**Machine:** AMD Ryzen 9 5900X (24 logical CPUs), 64 GiB RAM, Windows.  
**Corpora:** 315.84 MiB across `canterbury`, `logs`, `smallfiles`, `csv`, `binaries`, `json`, `versioned`, `tree`, and `enwik8`.

Ratios are input bytes divided by archive bytes. Speeds are MB/s using decimal megabytes
(10^6 bytes/s). Pooled ratio is total input divided by total archive; pooled speed is
total input divided by the sum of per-corpus times.

## CAT profiles

All eight profiles were run with `-T 24`. Each archive was extracted and compared
byte-for-byte with its input.

| preset | archive MiB | ratio | pack MB/s | extract MB/s |
|---|---:|---:|---:|---:|
| `fastest` | 132.1 | 2.39 | 722.63 | 168.97 |
| `extra fast` | 75.0 | 4.21 | 145.56 | 169.09 |
| `fast` | 69.2 | 4.56 | 56.79 | 129.71 |
| `balanced` | 60.1 | 5.25 | 12.63 | 109.63 |
| `medium` | 50.9 | 6.21 | 3.98 | 4.46 |
| `high` | 49.9 | 6.33 | 3.57 | 4.01 |
| `extra high` | 47.5 | 6.65 | 1.37 | 2.17 |
| `max` | 43.6 | 7.25 | 0.05 | 0.32 |

### Ratio by corpus

| corpus | `fastest` | `extra fast` | `fast` | `balanced` | `medium` | `high` | `extra high` | `max` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| canterbury | 2.323 | 4.049 | 5.120 | 5.613 | 6.883 | 7.029 | 7.029 | 7.745 |
| logs | 3.724 | 7.931 | 7.266 | 9.997 | 14.423 | 14.507 | 15.844 | 16.841 |
| smallfiles | 2.819 | 4.856 | 5.217 | 5.862 | 6.844 | 6.925 | 7.753 | 8.721 |
| csv | 2.575 | 5.653 | 5.682 | 7.671 | 9.105 | 9.119 | 9.865 | 10.007 |
| binaries | 1.717 | 2.297 | 2.723 | 2.982 | 3.281 | 3.358 | 3.407 | 3.975 |
| json | 3.414 | 6.307 | 5.723 | 7.695 | 10.654 | 10.690 | 11.789 | 12.019 |
| versioned | 3.616 | 46.230 | 43.726 | 61.013 | 84.173 | 84.373 | 92.916 | 58.706 |
| tree | 2.664 | 4.127 | 4.492 | 4.942 | 5.467 | 5.543 | 5.953 | 6.502 |
| enwik8 | 1.831 | 2.871 | 3.151 | 3.563 | 4.300 | 4.424 | 4.569 | 5.016 |

## Reference tools

The same nine corpora were measured with 27 reference configurations: 7-Zip 26.06,
zstd 1.5.6, xz 5.8.3, brotli 1.2.0, gzip 1.14, bzip2 1.0.8, LZ4 1.11.1, zpaq 7.15,
bzip3 1.5.5, Python 3.14 `zipfile`, and Windows `bsdtar` for the tar-store baseline.
Every tool that supports multiple threads was given all 24 logical CPUs; brotli, gzip,
bzip2, Python zip, and tar store are single-threaded. Every reference archive was also
extracted and compared byte-for-byte before its row was recorded.

| tool | ratio | pack MB/s | extract MB/s |
|---|---:|---:|---:|
| zpaq -m5 | 7.098 | 0.66 | 0.66 |
| zpaq -m4 | 6.469 | 2.34 | 2.18 |
| zpaq -m3 | 5.798 | 6.54 | 5.55 |
| 7z -mx9 | 5.678 | 4.10 | 61.23 |
| xz -9e | 5.615 | 1.55 | 72.83 |
| brotli -11 | 5.460 | 0.77 | 82.01 |
| 7z -mx5 | 5.458 | 4.97 | 60.96 |
| bzip3 | 5.417 | 27.42 | 12.82 |
| zstd -22 | 5.414 | 2.22 | 90.69 |
| zstd -19 | 5.290 | 3.55 | 93.45 |
| xz -6 | 5.242 | 6.41 | 80.36 |
| brotli -6 | 4.472 | 39.09 | 85.19 |
| bzip2 -9 | 4.463 | 17.87 | 35.08 |
| zpaq -m2 | 4.369 | 7.66 | 29.86 |
| zstd -9 | 4.076 | 81.05 | 93.84 |
| zpaq -m1 | 3.683 | 50.51 | 34.40 |
| xz -0 | 3.667 | 107.58 | 90.09 |
| gzip -9 | 3.635 | 20.77 | 71.29 |
| zstd -3 | 3.611 | 131.45 | 92.95 |
| zip -9 | 3.532 | 32.38 | 87.25 |
| zstd -1 | 3.354 | 140.91 | 93.76 |
| brotli -1 | 3.313 | 101.29 | 81.32 |
| gzip -1 | 3.102 | 77.24 | 68.46 |
| lz4 -12 | 3.053 | 62.92 | 95.60 |
| zip -1 | 2.470 | 84.92 | 85.88 |
| lz4 -1 | 2.333 | 122.15 | 91.89 |
| tar (store) | 0.989 | 154.08 | 103.33 |

## Method and caveats

- CAT was timed with wall-clock `perf_counter()` around each CLI invocation. Reference
  tools used the same clock around their pack and extract commands.
- CAT rows are one run per case, except `fastest`, `extra fast`, and `fast`, which were
  re-timed as the best of five. Reference rows are one run per corpus per direction.
- `max` was measured with its declared fixed geometry, `-b 64M`. The default `max`
  multi-geometry trial can choose a smaller candidate on some inputs; the `versioned`
  row is visibly affected by the fixed geometry.
- All timings are from one machine and are sensitive to load, cache state, and tool
  versions. Treat them as a reproducible baseline, not as absolute throughput limits.
- The measured CAT binary had SHA-256
  `61bdff7b500ffa83867d80d9db796677d72ad691a5e7af266c5f4057fe9a9f9d`.
  Later source cleanup and CAT Studio fixes did not change the compression algorithms
  or the archive format.

## Raw data

- [`benchmarks/cat_profiles_current.csv`](benchmarks/cat_profiles_current.csv) — all
  315 rows: 8 CAT presets and 27 reference configurations across 9 corpora.
- [`benchmarks/cat_profiles_current.jsonl`](benchmarks/cat_profiles_current.jsonl) —
  full-precision CAT rows, including elapsed seconds and archive-size fields.
- [`benchmarks/mainstream_current.jsonl`](benchmarks/mainstream_current.jsonl) —
  full-precision reference rows with tool settings and archive hashes. Local command
  lines were removed from the published copy.
