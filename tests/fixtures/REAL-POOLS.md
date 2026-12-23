# Real OpenZFS pools for the lamzfs reader

Built on 2026-12-21 inside a throwaway guest (VM 380, Debian 13, kernel 6.12.122+deb13-amd64) on
file-backed vdevs. Nothing was imported on a hypervisor host. The VM is destroyed.

## OpenZFS

- `zfs-2.3.9-0+deb13u1` and `zfs-kmod-2.3.9-0+deb13u1` (Debian `zfs-dkms` + `zfsutils-linux`, `contrib`).
- Every pool was created with `-o ashift=12`, `-O mountpoint=none`, current default feature set
  (feature flags per pool are in `transcripts/<pool>.zpool-get-all.txt`, pool version `-`, i.e. feature flags).

## Guest setup (commands)

```
# /etc/apt/sources.list.d/debian.sources: Components: main contrib
apt-get update
apt-get install -y linux-image-amd64 linux-headers-6.12.122+deb13-amd64 build-essential zstd python3
reboot                      # the template's 6.12.57 had no matching headers; first boot upgraded to 6.12.122
apt-get install -y zfs-dkms zfsutils-linux
modprobe zfs
FIX=$HOME/out bash ./make-real-pools.sh          # about 5 minutes
# real_big_directory was rerun alone after the trim line was added and merged into the output:
BUILD=big_directory FIX=$HOME/out-b bash ./make-real-pools.sh
```

## Files

| File | What |
|---|---|
| `make-real-pools.orig.sh` | The script as found in `~/lamzfs-zfs-fixes/tests/` |
| `make-real-pools.sh` | The patched script that produced these images |
| `make-real-pools.patch` | `diff -u orig patched` |
| `raidz-vectors.py` | Builds the RAID-Z1 vectors from the exported pool with `zdb -R` |
| `REAL-MANIFEST.json` | The six manifest entries in the schema `tests/real_pools.rs` reads (members are the file names below) |
| `real_<name>.<n>.img.zst` | zstd -19 of each member image (`cp --sparse=always` first) |
| `real_labels.<variant>.<n>.img.zst`, `real_labels.variants.json` | Label and destroyed-pool cases (not in `REAL-MANIFEST.json`) |
| `transcripts/<name>.contents.tsv` | Expected contents: `f<TAB>path<TAB>size<TAB>sha256`, `l<TAB>path<TAB>target` |
| `transcripts/<name>.zpool-get-all.txt` | `zfs version`, `zpool get all`, `zpool status` |
| `transcripts/<name>.zfs-get-all.txt`, `.zfs-list.txt` | Dataset properties and list |
| `transcripts/<name>.zdb/` | `C.txt` (zdb -C), `dd.txt`, `mos-object-directory.txt` (object 1), `pool_props.txt`, `DD.txt`, `dddd-<dataset>.txt`, `labels-<member>.txt`, plus the per-pool files below |
| `run.log` | Output of the full run; its `real_big_directory` lines are superseded by the separate rerun that is merged into the images, transcripts and manifest |

## Pools

| Pool (fixture) | Members | Notes |
|---|---|---|
| `real_raidz1_big` | 3 x 256 MiB RAID-Z1 | `ROOT/boot` (recordsize 128K, lz4): `vmlinuz-big` 6 MiB, `initrd-mid` 2.5 MiB random, `initrd-compressible` 8 MiB; `ROOT/large` (recordsize 1M): `large-record.bin` 3 MiB random. 105 multi-sector blocks in odd mebibytes. bootfs `ROOT/boot`. Images are 6.1 MiB each |
| `real_spill_links` | 1 x 128 MiB | Datasets `legacy` (dnodesize=legacy) and `auto`; symlinks of 20, 200, 400, 800, 1500, 4000 bytes. `zdb -dddd` objects in `transcripts/real_spill_links.zdb/object-*`; SPILL_BLKPTR set on legacy 200/400/800/1500/4000 and auto 800/1500/4000 |
| `real_pre_sa` | 1 x 128 MiB | Dataset `old`, ZPL version 4, objects show `ZFS znode` bonus. `dir/file` plus symlinks of 20, 55, 56, 57, 200 bytes. `object-ino*.txt` |
| `real_many_datasets` | 1 x 512 MiB | `ROOT/pve-1` plus 700 children of `data` (350 filesystems, 350 volumes), 704 datasets listed. bootfs `ROOT/pve-1`. Image 3.3 MiB |
| `real_big_directory` | 1 x 256 MiB | `/d` grew to 30000 entries and kept every 1000th (30 survivors). Object 2: maxblkid 256, 113 live data blocks, so the rest are holes (`L0 0:0:0`). `directory-object-2*.txt`. Image 6.6 MiB |
| `real_dedup` | 1 x 128 MiB | `dd` with dedup=on, checksum=sha256; `a`, `b`, `c` identical 1 MiB, `unique` 512 KiB. The pool got `fast_dedup` (FDT format DDT; see `DD.txt`) |
| `real_labels` | 3 x 64 MiB RAID-Z1 | Not in `REAL-MANIFEST.json`. Variants: `clean`, `l0zeroed` (first 256 KiB of member 0 zeroed), `l0l1zeroed` (first 512 KiB of member 0), `destroyed` (`zpool destroy` after export and re-import). Label state field is `2` in the destroyed copy (`labels-m*.txt`) and `zpool import -D` lists it as `ONLINE (DESTROYED)`. Dataset `lab`, bootfs `lab`, `pattern.bin` 3,000,000 bytes, `note.txt`, symlink `link` |

## What zdb shows (the answers the fixtures were built for)

- bootfs on disk is the dataset's object number in decimal, held in the pool_props ZAP
  (`pool_props = 63` in the MOS object directory, then `bootfs = 148` for `real_raidz1_big`,
  matching `Dataset lamzr_rzbig/ROOT/boot [ZPL], ID 148` in `dd.txt`; `real_many_datasets`: `bootfs = 69`,
  `ROOT/pve-1 ... ID 69`; `real_labels`: `bootfs = 132`). `zpool get bootfs` prints the name.
- RAID-Z1 parity slot (`transcripts/real_raidz1_big.zdb/raidz-vectors.{txt,json}`): 12 multi-sector blocks
  (6 even, 6 odd mebibyte of the vdev, psize 0x20000 and 0x100000), each read with
  `zdb -e -p <dir> -R <pool> 0:<offset>:<psize>:r`. Even mebibytes: the plain map (column 0 is parity) reproduces zdb's bytes
  6 of 6, the swapped map 0 of 6. Odd mebibytes: plain 0 of 6, swapped (columns 0 and 1 trade member and offset) 6 of 6.
  Each entry lists the member file, byte offset, size, sha256 and first 16 bytes of every column. The XOR check
  (parity equals XOR of data columns) holds under both maps because XOR of three columns is symmetric, so only the
  zdb data match discriminates.
- Spill: `SPILL_BLKPTR` in the dnode flags and `192 bonus System attributes` for the spilled symlinks.
- Big directory: `Fat ZAP stats` shows `Total blocks` as the high-water mark (maxblkid + 1), not the live count.

## Script changes

See `make-real-pools.patch`. In order:

1. `FIX` and `TRANS` can be set from the environment (output directory, transcript directory).
2. `create_pool` writes a cachefile and `live_zdb` uses `zdb -U` on it. The original ran `zdb` on imported pools created with `cachefile=none`, which can't open them.
3. New helpers: `exported_zdb`, `member_dir`, `record_props`, `record_contents`, `record_zdb`.
4. `finish` records props, syncs, exports, runs `record_zdb`, and compresses a `cp --sparse=always` copy.
5. RAID-Z1 pool: the `zdb -ddddd` listing is saved and counted from the file; calls `raidz-vectors.py`.
6. Spill pool: records `zdb -dddd` for every link and tests the saved file with `grep -q` (a `zdb | grep -q` pipeline under `set -o pipefail` can fail on SIGPIPE and miss the flag).
7. Pre-SA pool: records `zdb -dddd` of the directory, file, and links.
8. Many-dataset pool: uses `record_zdb`; also prints the `bootfs` line from the pool_props object.
9. Big directory: the original compared `Total blocks` with maxblkid + 1, which is always equal (high-water mark), so it could never pass. It now counts the data blocks `zdb -ddddd` lists, leaving out holes (`L0 0:0:0`). It keeps every 1000th name instead of every 100th (the first run with every 100th failed the broken check, so the effect of that change was not isolated), and runs `zpool trim -w` to shrink the image.
10. Dedup pool: records `zdb -ddddd` of the dataset and `zdb -DDD`.
11. New `build_label_cases` (pool `real_labels`) with `copy_images` and `save_variant`.
12. The final loop runs the builders named in `BUILD` (default all seven).

Not covered: a pool mid-`zpool replace` or with a spare in use (as the original script says).

## Second batch (OpenZFS 2.3.9, 49 pools)

A second VM batch built 49 pools for the feature audit (`~/lamco-admin/projects/lamboot/fs-crate-review/08-lamzfs-feature-audit-2026-12-22.md`, section 7). They are too large to commit. `tests/real_pools2.rs` opens every pool with every member image, walks the whole tree, and compares sizes and SHA-256 (read through `read_at`), symlink targets and byte-exact names with the kernel's `contents.tsv`; each redundant pool is also opened with a member left out and in reverse member order. Run it with:

```
LAMZFS_POOLS2=<batch>/out cargo test --release --test real_pools2 the_second_batch -- --nocapture
```

`LAMZFS_POOLS2_RAW` (default `<batch>/raw`), `LAMZFS_POOLS2_KEEP=1` and `LAMZFS_POOLS2_ONLY=name,name` tune the run. The pools lamzfs refuses by design (RAID-Z2 and Z3, stripes, log and special vdevs, dRAID, a removed vdev) must be refused with the typed token listed in `expected()`; a gang block is refused for its one file.

Some of the pools are committed under `tests/fixtures/real2/` (`extract.sh` copies them from a batch directory) and run in every `cargo test`:

| Pool | Members | What it holds |
|---|---|---|
| `real_names` | 1 | Two of its ten datasets have rows: `cs_none` (case variants, NFC and NFD names, invalid UTF-8 names in a micro and a fat ZAP) and `nfd`. One file in 25 is read, every name is compared with the listing |
| `real_roles_cache` | 2 | A data device and an L2ARC device with no label; imports in either member order |
| `real_zfs24_clone` | 1 | OpenZFS 2.4.5 with `block_cloning` and `physical_rewrite` active: reflinked files (same dataset, diverged by a 4 KiB overwrite), `copy_file_range` across datasets, and two files rewritten with `zfs rewrite -P`, whose block pointers set a padding bit |
