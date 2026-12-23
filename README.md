# lamzfs

[![Crates.io](https://img.shields.io/crates/v/lamzfs.svg)](https://crates.io/crates/lamzfs)
[![Docs.rs](https://docs.rs/lamzfs/badge.svg)](https://docs.rs/lamzfs)
[![CI](https://github.com/lamco-admin/lamzfs/actions/workflows/ci.yml/badge.svg)](https://github.com/lamco-admin/lamzfs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](#license)
[![Website](https://img.shields.io/badge/website-lamco.ai-blue.svg)](https://lamco.ai/open-source/lamboot-filesystems/lamzfs/)

A `no_std` + `alloc`, **read-only** ZFS pool reader for UEFI bootloaders, from
Lamco Development LLC.

`lamzfs` imports a ZFS pool over a plain byte source, walks to one dataset, and
reads its files: Enough for a bootloader to find a kernel and initramfs without
the OpenZFS kernel module, without `std`, and without a GPL UEFI driver. The
motivating target is Ubuntu and Debian root-on-ZFS, which keep a simple `bpool`
boot pool, and Proxmox VE's. **Read-only by construction**: There is no write
path and no `BlockWrite`.

- **Website:** [lamzfs on lamco.ai](https://lamco.ai/open-source/lamboot-filesystems/lamzfs/), part of [LamBoot](https://lamco.ai/products/lamboot/), the bootloader lamzfs is maintained for
- **Documentation:** [docs.rs/lamzfs](https://docs.rs/lamzfs) and the [LamBoot docs](https://lamco.ai/products/lamboot/docs/)
- **Repository:** [github.com/lamco-admin/lamzfs](https://github.com/lamco-admin/lamzfs)
- **Changelog:** [CHANGELOG.md](https://github.com/lamco-admin/lamzfs/blob/main/CHANGELOG.md)
- **Company:** [Lamco Development LLC](https://lamco.ai/)

## What it reads

- **Topologies:** One top-level vdev: A single disk, a mirror, or a
  single-parity **RAID-Z1**, including degraded reads that rebuild a missing or
  corrupt column from parity. A mirror with a member missing or unreadable reads
  from the members that are present, verifying every block's checksum, and when
  none of the pool's devices is present the error says so
  (`label_member_missing`). Two members that claim one device GUID (a cloned
  disk) are refused (`label_duplicate_member`). RAID-Z1 blocks of several sectors read correctly
  in odd mebibytes of the vdev, where parity and the first data column trade
  places; that mapping is checked against pools OpenZFS 2.3.9 wrote, healthy and
  with each member missing in turn.
- **Disks being replaced and spares in use:** A mirror or RAID-Z1 child that is
  a `replacing` or `spare` node reads from its original disk when the label
  shows nothing that says it missed a write (no `offline`, `faulted`, `DTL` or
  `resilver_txg`) and the other child is the one being filled. The new disk of
  an unfinished replace and a spare are never read from, because they may be
  partial and the labels don't prove a resilver finished. When only such a
  device is present the pool is refused (`topo_replace_incomplete`). A spare
  that took over from an offline disk reads through the mirror's other member.
- **A log vdev beside the data vdev:** A pool whose only extra top-level vdev
  is a log (SLOG) vdev reads from its data vdev, because a log vdev holds the
  intent log and never committed data. Hand over the log vdev's member as well:
  Only its own label says it's a log, and a data vdev's label says only how many
  top-level vdevs there are. The pool reads as of its last committed transaction
  group. Records that exist only in an unreplayed intent log (a synchronous
  write just before a power cut or crash) aren't seen, the same as for a pool
  with no log vdev, and nothing reports them. Special and dedup vdevs, a second
  data vdev, and any extra vdev that isn't clearly a log still refuse.
- **Pool import:** The config comes from all four labels of every member, and
  the one with the highest `txg` wins, so a zeroed or overwritten first
  label doesn't fail a sound pool and a mirror member that missed the last
  writes can't supply the active uberblock. A pool that was destroyed is
  refused (`pool_destroyed`); an exported pool still imports.
- **Pools as installers create them:** Proxmox VE's (every feature enabled),
  Ubuntu's `bpool` and its `rpool` with `dnodesize=auto`, `xattr=sa`,
  `acltype=posixacl` and `normalization=formD`.
- **Compression:** `off`, `zle`, `lzjb`, `lz4`, `gzip` and `zstd` (each a
  feature).
- **Checksums:** Fletcher-2/4, SHA-256, SHA-512 (OpenZFS's SHA-512/256) and
  BLAKE3 (keyed with the pool's checksum salt, as OpenZFS does).
- **Datasets:** `datasets()` lists them breadth-first: The root dataset first,
  parents before children, depth never decreasing. Siblings keep their
  directory's order, which is stable for a pool but unspecified. `bootfs()`
  returns the dataset the pool boots from as a path, without listing the rest,
  so a host with thousands of virtual machine disks doesn't pay for them at
  boot.
- **Files and directories:** Micro and fat ZAP directories, names over 255
  bytes (`longname`), names that aren't UTF-8 (kept as bytes: `DirEntry::name`
  is `None` for them, `name_bytes` and the `_raw` path methods read them
  exactly), a file's size through the dataset's system-attribute registry,
  regular files in a pool from before system attributes, large dnodes, large blocks, and the indirect block-pointer
  tree (sparse-file aware, including the holes `hole_birth` records). A large
  directory lists every leaf, even past a leaf that was freed.
- **Symlinks:** `read_link` returns the target bytes OpenZFS stored, whether
  they sit in the dnode's bonus buffer, in a spill block, or after the znode in
  a pool from before system attributes.

## What it refuses

Everything else fails with a typed error and a stable token
([`Error::token`](https://docs.rs/lamzfs/latest/lamzfs/enum.Error.html#method.token)),
never a wrong read:

- **Active read features it doesn't implement**, checked in the label before
  the MOS is read and in the MOS `features_for_read` set after:
  `raidz_expansion`, `device_removal`, `draid`,
  `dynamic_gang_header`, `redacted_datasets`, `redaction_list_spill`, the
  OpenZFS 2.5 features `tinyzap` and `draid_failure_domains`, `anyraid` (an
  AnyRAID vdev, in OpenZFS development builds), and any
  feature it doesn't know (`feat_unknown_read_incompat`). A pool with both
  dRAID features active is refused as `draid_failure_domains`. A micro ZAP with its
  reserved header bytes in use (what TinyZAP does) is
  `zap_micro_reserved`.
- **Several top-level vdevs** (`topo_multi_toplevel`): A stripe such as
  Proxmox's RAID0, RAID10, or a pool with special or dedup vdevs, and a pool
  with a log vdev whose member isn't supplied or that has any other extra vdev
  too. A lone log vdev beside the data vdev reads (see above).
- **A replace or spare it can't prove complete** (`topo_replace_incomplete`):
  Only the new disk of a replace in progress, or a spare, is present, or the
  original's label carries a sign it missed writes. A single-disk pool being
  replaced has no mirror to read and refuses as `topo_unknown`.
- RAID-Z2/3 and dRAID, gang blocks (`gang_block`), and encrypted datasets
  (`encryption`; an unencrypted `/boot` beside them still reads).
- Skein and Edon-R checksums, block by block (`csum_skein`, `csum_edonr`).
  Both are keyed with the pool's salt, and no permissive Rust implementation
  of either offers a keyed mode (Debian packages neither).
- **Destroyed pools** (`pool_destroyed`), because their devices may have been
  reused since.

Some things aren't done and don't refuse, so a caller should know them:

- Only a dataset's head opens. Snapshots, bookmarks and a clone's origin aren't
  reachable.
- A name is matched byte for byte. A dataset with `casesensitivity=insensitive`
  or a `normalization` setting stores names as written, so a request in another
  case or Unicode form reads as not found, never as a different file.
- The intent log is neither replayed nor detected, so a write that hadn't
  reached a transaction group when power failed isn't seen.
- ACLs and permissions aren't enforced, and extended attributes aren't exposed.

### Limits

Disk-controlled sizes are bounded, so a crafted pool gets an error and not an
abort or an unbounded allocation:

| Limit | Value |
|---|---|
| `Zfs::read` file size (`MAX_FILE_BYTES`) | 256 MiB |
| `Zfs::read_link` target (`MAX_SYMLINK_BYTES`) | 4,096 bytes |
| `Zfs::datasets` entries (`MAX_DATASETS`) | 8,192, deepest dropped first |
| Dataset nesting (`MAX_DATASET_DEPTH`) | 16 levels |
| One directory listing | 262,144 entries, 65,536 leaf blocks (more is `zap_blocks_cap`), 32 MiB of names and values |
| One directory entry | A name of at most 1,024 bytes and a value of at most 64 KiB |

Directory buffers are allocated fallibly, so running out of memory is
`OutOfMemory`.

## Installation

```sh
cargo add lamzfs
```

or in `Cargo.toml`:

```toml
[dependencies]
lamzfs = "0.2"
```

The minimum supported Rust version is 1.87. The crate is `no_std` and needs
`alloc`; the `std` feature only adds `impl std::error::Error for Error`. It
contains no `unsafe` (`#![forbid(unsafe_code)]`).

### Features

| Feature | Default | What it adds |
|---|---|---|
| `lz4`, `zstd`, `gzip`, `lzjb` | yes | That compression algorithm |
| `mirror` | yes | Mirror topologies |
| `sha512` | yes | SHA-512/256 checksums (`sha2`) |
| `blake3` | yes | BLAKE3 checksums (`blake3`, portable Rust) |
| `std` | no | `impl std::error::Error for Error` |

For `x86_64-unknown-uefi`, build in release mode: `sha2` 0.11's x86 backend
hits an LLVM error in unoptimized builds for that target. Release builds, and
every other target, are unaffected.

## Usage

Implement `BlockRead` over your device, then import and read:

```rust
use lamzfs::{BlockRead, PoolMember, Zfs};

struct Image(Vec<u8>);

impl BlockRead for Image {
    type Error = ();

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ()> {
        let start = usize::try_from(offset).map_err(|_| ())?;
        let end = start.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(start..end).ok_or(())?);
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(std::env::args().nth(1).ok_or("usage: boot <image>")?)?;
    let device_size_bytes = bytes.len() as u64;
    let member = PoolMember::new(Image(bytes), device_size_bytes);

    // One PoolMember per device of the pool's single top-level vdev.
    let mut zfs = Zfs::import(vec![member]).map_err(|e| e.token())?;
    println!("pool {} ({:#x})", zfs.pool_name(), zfs.pool_guid());

    // A dataset path is its child-directory components under the pool root;
    // the pool's bootfs names the one to boot from.
    let boot = zfs.bootfs().map_err(|e| e.token())?.unwrap_or_default();
    let boot: Vec<&str> = boot.iter().map(String::as_str).collect();

    for entry in zfs.read_dir(&boot, &[]).map_err(|e| e.token())? {
        println!("{:?} {}", entry.kind, entry.name().unwrap_or("(not UTF-8)"));
    }
    let kernel = zfs.read(&boot, &["boot", "vmlinuz"]).map_err(|e| e.token())?;
    println!("{} bytes", kernel.len());
    Ok(())
}
```

See [`examples/zfsdump.rs`](https://github.com/lamco-admin/lamzfs/blob/main/examples/zfsdump.rs)
for a runnable host tool.

## Testing

The fixtures are real pools that OpenZFS wrote through its kernel module, so the
kernel is the oracle: Every file must hash to what the kernel wrote, and every
refused layout must fail with its named token. `tests/fixtures/regen.sh` builds
the original `compatibility=grub2` pools and `tests/fixtures/regen-installer.sh`
the installer-shaped and refused ones (both need the ZFS kernel module and
sudo). `tests/make-real-pools.sh` builds the pools for the cases those two
don't reach, with OpenZFS 2.3.9 on Debian 13 and `zdb` output as a second
oracle. They cover RAID-Z1 with multi-MiB files read healthy and with each
member missing, symlinks in a spill block and in a pre-SA dataset, 704 datasets
with `bootfs`, a directory that lost leaves, a dedup pool, and a RAID-Z1 pool
with its first labels zeroed or destroyed. The fixtures aren't in the published
crate. Four fuzz targets live in
[`fuzz/`](https://github.com/lamco-admin/lamzfs/blob/main/fuzz/README.md), and
CI runs each of them on every pull request.

A larger batch of 60 pools built with OpenZFS 2.3.9, 2.4.5 and a development
build covers `ashift` 9 to 14, RAID-Z1 of three to six members and the other
layouts above, mirrors with members missing or being replaced, record sizes up
to 16 MiB, pool versions 15 and 28, each checksum and compression algorithm it reads,
and the refused layouts. The images are too large to commit (three of the pools
are in `tests/fixtures/real2/` and run with a plain `cargo test`). Point
`LAMZFS_POOLS2` at a batch's `out/` directory to run the rest:

```sh
LAMZFS_POOLS2=/path/to/out cargo test --release --test real_pools2 -- --nocapture
```

Each pool is opened with every combination of members the layout allows, walked
end to end, and compared with the tree the kernel wrote: every file by size and
SHA-256, every link target and every name. A pool may read exactly, read except
for single files that fail with a typed error, or be refused with a named token;
a wrong byte, a wrong name or a panic fails the run. `LAMZFS_POOLS2_ONLY=a,b`
limits it to pools whose names contain a fragment.

## Upgrading from 0.1

- Add a wildcard arm where you match on `Error`, `LabelReason`, `Location` or
  `EntryKind`.
- Build a `PoolMember` with `PoolMember::new(reader, device_size_bytes)`, not a
  struct literal. Match `Stat`, `DirEntry` and `PoolId` with `..`.
- Replace `entry.name` with `entry.name()` (an `Option<&str>`, `None` for a name
  that isn't UTF-8) or `entry.name_bytes()`. Open such an entry with the `_raw`
  methods, which take the path as byte components.
- `Zfs::datasets` now lists breadth-first, and `MAX_DATASETS` is 8,192.

## Basis

The on-disk **decoders** are vendored from
[rzfs](https://github.com/cybojanek/rzfs), electing the MIT half of its
`GPL-2.0 OR MIT` dual license, so no GPL code is linked. The orchestration (pool
import, vdev routing, feature gate, dataset walk, path resolve, file read) is
new `lamzfs` code. The crate is scalar-only. See
[`NOTICE`](https://github.com/lamco-admin/lamzfs/blob/main/NOTICE) for
attribution.

## About Lamco

[Lamco Development LLC](https://lamco.ai/) writes LamBoot, a memory-safe UEFI
bootloader in Rust, and the filesystem readers it boots from. lamzfs is the
ZFS one.

## Contributing

Issues and pull requests are welcome at
[github.com/lamco-admin/lamzfs](https://github.com/lamco-admin/lamzfs). A change
to the read path should come with a fixture built by one of the scripts in
`tests/fixtures/`. The crate sets `doctest = false`, because the vendored decoders'
examples don't build here, so a plain `cargo test` skips the `compile_fail`
checks that pin the `#[non_exhaustive]` structs. Run them with
`cargo test --doc --all-features -- NonExhaustiveStructs`; CI does. A change
that touches pool layout, member choice or names should also run the real-pool
harness described under Testing, when you have a batch built with the kernel
module.

## License

The crate as published is **MIT**
([LICENSE-MIT](https://github.com/lamco-admin/lamzfs/blob/main/LICENSE-MIT)).
The vendored rzfs decoders are MIT only, by the election recorded in
[`NOTICE`](https://github.com/lamco-admin/lamzfs/blob/main/NOTICE). The code
written for lamzfs is additionally available under the Apache License, Version
2.0 ([LICENSE-APACHE](https://github.com/lamco-admin/lamzfs/blob/main/LICENSE-APACHE)),
as each of its files' SPDX headers says.

Copyright 2025-2026 Lamco Development LLC.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you shall be licensed as above, without any
additional terms or conditions.
