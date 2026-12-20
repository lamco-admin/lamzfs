# lamzfs fuzz targets

Coverage-guided fuzzing of the read path with [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)
(libFuzzer). Every target asserts the denial-of-boot contract (SPEC-LAMZFS §2.5):
arbitrary or hostile bytes must produce a typed error, never a panic, an
out-of-bounds read, an unbounded allocation, or an unbounded loop.

## Targets

| target   | surface |
|----------|---------|
| `import` | vdev label, config nvlist (XDR), uberblock scan + checksum, MOS root |
| `walk`   | dnode indirect tree, ZAP (micro + fat), DSL walk, file read + decompress |
| `link`   | symlink targets: SA registry and layout walk, bonus and spill buffer parse, legacy znode |
| `path`   | multi-member import + topology match, hostile dataset/file path resolve |

## Running

```bash
cargo +nightly fuzz run import
cargo +nightly fuzz run walk
cargo +nightly fuzz run path
cargo +nightly fuzz run link
```

## Seeding (important)

Random bytes almost never satisfy the label magic + nvlist + uberblock checksum,
so `import`/`walk` need a valid pool to reach the interesting decode and read
code. Their input is a *sparse* image (a size class, then blocks each made of a
4-byte index and 4 KiB of data; everything else reads as zeros), because a real
pool is 128 to 256 MiB but only 2 to 5 MiB of it is non-zero. Build the corpus
from the committed fixtures (needs `zstd` and `python3`):

```bash
fuzz/seed-corpus.sh
```

Run with a larger input limit than libFuzzer's default: `-- -max_len=8388608`.
The `path` target takes an `Arbitrary`-derived struct, so it does not use image
seeds.

## Long campaigns

```bash
fuzz/campaign.sh <target> <minutes> [workers]   # keeps going past crashes
fuzz/triage-artifacts.sh [target]                # groups the saved inputs by failure site
```

## Artifacts

Crashes are written to `fuzz/artifacts/<target>/`. Reproduce with:

```bash
cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<crash-file>
```
