# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **RAID-Z1 reads of multi-sector blocks in odd mebibytes.** In every odd
  mebibyte of the vdev, the parity column and the first data column trade
  places; the column map kept parity first everywhere, so a block of two or
  more sectors there failed with `ChecksumMismatch { what: "raidz_unrecoverable" }`
  (a kernel or initrd of a few megabytes on RAID-Z1 hits it; single-sector
  blocks are unaffected because their parity equals their data). Degraded reads
  were wrong in the same blocks. The vectors in the tests are the columns that
  `zdb -R` returned for 28 blocks across four mebibytes of a RAID-Z1 pool, and
  `tests/vectors/raidz1-zdb-vectors.py` regenerates them. A RAID-Z1 pool built
  by OpenZFS 2.3.9 confirms it: Of 12 multi-sector blocks checked against
  `zdb -R`, the 6 in even mebibytes match the plain map and the 6 in odd ones
  match only the swapped map, and every file in the pool (6 MiB kernel,
  initrds, a 1 MiB-record file) reads byte-exact healthy and with each member
  missing in turn, which needs the parity where the map puts it.
- **Holes written by `hole_birth`.** A pointer with no DVA but with its birth
  time and sizes set (what OpenZFS writes for a freed or never-written range
  when `hole_birth` is active, as in a directory that lost leaves) was read as
  a block and failed with `Inconsistent("bp_no_readable_copy")`. It's a hole
  now, at the top of a dnode and at every indirect level, so it reads as zeros
  in a file and ends no listing early. The synthetic tests of the leaf walk
  hadn't used this encoding.
- **Two panics on crafted metadata.** A ZAP object whose block is shorter than
  8 bytes (an embedded block pointer can declare 4) panicked on the slice that
  reads the block type; it's now `Inconsistent("zap_short")`. A RAID-Z block
  offset near the top of the range overflowed the column offset arithmetic,
  which panics where overflow checks are on and wraps silently where they
  aren't; the column map now refuses it with `Inconsistent("raidz_geom")`.
- **Large directories.** A fat-ZAP listing stopped at the first block ID that
  read as a hole, so every entry in a later leaf vanished with no error (and a
  path lookup reported the file as not found). A freed leaf leaves such a hole.
  The walk now covers every block ID up to the dnode's last, up to 65,536.
- **Memory a crafted directory can claim.** Every entry of a leaf could claim
  a huge name and value over one shared chunk chain. One 128 KiB block cost
  275 MiB. A name is now at most 1,024 bytes, a value at most 64 KiB, the
  names and values of one listing at most 32 MiB, and a listing at most
  262,144 entries (one leaf pointed to from many block IDs listed its entries
  once per ID). Past a limit the listing is `Inconsistent` with the token
  `zap_entry_size`, `zap_bytes_cap` or `zap_entries_cap`. Buffers are
  allocated fallibly, so running out is `OutOfMemory` and not an abort.
- **Import trusted one label of one member.** The pool config came from the
  first label of the first member only, so a zeroed or overwritten first label
  (a partition table or boot block written over it) failed an otherwise sound
  pool with `BadLabel(BadChecksum)`, and a mirror member whose first label was
  bad wasn't found. Import and `peek_pool_id` now read all four labels of
  every member, take the config with the highest `txg`, and find a member by
  its GUID in any of its labels.
- **A destroyed pool was imported.** The label's `state` was never read, so
  devices of a pool the owner had destroyed offered their old kernel. A pool
  whose newest config says destroyed now fails with `Unsupported("pool_destroyed")`
  from `Zfs::import` and `peek_pool_id`. An exported pool still imports.

### Behavior change

- **`datasets()` order.** The list is now breadth-first, and that order is
  guaranteed and documented: The root dataset first, parents before children,
  depth never decreasing. It was depth-first (the last-found subtree first,
  despite the documentation saying breadth-first), so code that read the old
  order will see a different one. Siblings stay in their directory ZAP's order,
  which is stable for a pool but unspecified. The reason is the limit: With
  more datasets than `MAX_DATASETS`, breadth-first drops the deepest ones
  instead of a whole subtree chosen by ZAP order, so `rpool/ROOT/pve-1` isn't
  lost to a thousand volumes under `rpool/data`.

### Changed

- `MAX_DATASETS` is 8,192, up from 256. A Proxmox host with one zvol per
  virtual machine disk reached 256 and `datasets()` dropped the rest without
  saying so, `rpool/ROOT/pve-1` among them depending on the ZAP order.
  Past the limit the deepest datasets are the ones left out (see the order
  change above).
- The last eight production `unwrap`s (the system-attribute size reads in
  `dataset.rs` and the length prefixes in the LZ4 and zstd decoders) read their fixed-size
  fields with `first_chunk` and `split_first_chunk`, so a short buffer is an
  error and no library code can panic on an unwrap. The LZ4 and zstd prefix
  lengths no longer add to a constant before bounds checking.

### Added

- **`Zfs::bootfs`.** The pool's `bootfs` dataset as its path components under
  the pool root (`[]` is the root dataset), or `None` when the property isn't
  set. It reads the property from `pool_props` and names the dataset by walking
  its directory up to the root, so the cost is the dataset's depth, not the
  number of datasets. The path goes straight into `read_dir`, `stat`, `read`
  and `read_link`. A bootloader can use it to open the root dataset without
  listing the pool, which on a host with thousands of virtual machine disks
  means not walking every one of them at boot.
- **Symlink targets.** `Zfs::read_link` returns the target of a symlink as the
  bytes OpenZFS stored, at most `MAX_SYMLINK_BYTES` (4096, `PATH_MAX`); a path
  that isn't a link is `NotASymlink`. On a dataset with system attributes the
  target is the `ZPL_SYMLINK` attribute, which sits in the bonus buffer when it
  fits and in the spill block when it doesn't. It comes after other
  variable-length attributes (an ACL), so no fixed offset finds it: The reader
  walks the dataset's `SA_ATTRS` registry and layouts, then the buffer's length
  table. A dataset from before system attributes keeps the target after the
  znode in the bonus buffer, or in the first data block, and both read too. A
  declared length past the cap, a header that doesn't match its layout, and
  attributes that run past the buffer are errors. The `link` fuzz target covers
  it, and `tests/symlinks.rs` reads the link in every readable fixture pool.
- The fuzz targets read sparse pool images (only the non-zero 4 KiB blocks), so
  they can be seeded from the real pool fixtures, and CI now runs each target
  weekly and on every PR instead of only building it. CI also denies `unwrap`,
  `expect`, `panic!`, `todo!` and `unreachable!` in library code.

### Testing

- Real-pool evidence from OpenZFS 2.3.9 (Debian 13, file-backed vdevs; how it
  was made is in `tests/fixtures/REAL-POOLS.md`). `tests/make-real-pools.sh`
  built the pools the synthetic tests stand in for, and `tests/real_pools.rs`
  reads every one against what the kernel wrote: RAID-Z1 with multi-MiB files
  healthy and with each member missing, `read_link` on spill-block and pre-SA
  symlinks, `bootfs()` and `datasets()` on a pool with 704 datasets, a
  directory that lost leaves (all 30 live entries listed), a dedup pool, and a
  RAID-Z1 pool with its first label, or its first two, zeroed (imports) and a
  destroyed one (refused with `pool_destroyed`). `bootfs` on disk is the
  dataset's object number, as `bootfs()` assumes. The fixtures are not in the
  published crate.

## [0.1.4] - 2026-10-15

### Added

- **BLAKE3 checksums.** OpenZFS keys BLAKE3 with the pool's checksum salt (a
  32-byte value in the MOS object directory); lamzfs reads the salt at import
  and verifies BLAKE3 data and metadata blocks. It's behind the new default
  `blake3` feature, which uses the `blake3` crate in portable Rust. A dataset
  set to `checksum=blake3` was refused as `csum_unsupported` before.
- **Names over 255 bytes** (`longname`, OpenZFS 2.3) read like any other name;
  they live in fat ZAPs, which lamzfs already reads. The pool feature was
  refused before.

### Changed

- Skein and Edon-R blocks are refused as `csum_skein` and `csum_edonr`
  instead of `csum_unsupported`. Both are keyed with the pool's salt, and no
  permissive Rust implementation of either offers a keyed mode.
- A fat-ZAP value can be read as raw bytes, not only as one integer.

### Testing

- Three kernel-built fixtures: A pool checksummed with BLAKE3 throughout, a
  pool with a 300-byte file name and a 1,000-byte directory name, and Skein
  and Edon-R datasets beside a readable `/boot`. All three tests fail on
  0.1.3; the long-name pool replaces the old refusal fixture.

## [0.1.3] - 2026-10-15

### Fixed

- **A stale mirror member could win.** The active uberblock came from member
  0's first label only, so a mirror whose member 0 missed the last writes read
  as the older tree, with no error. It's now chosen from all four labels of
  every member, as ZFS does.
- **Pools with several top-level vdevs imported and read through member 0.**
  A stripe (Proxmox's RAID0) or a pool with log or special vdevs is now refused
  with `topo_multi_toplevel`, as the spec always said; a DVA naming any vdev
  but 0 is `dva_vdev`.
- **No pool feature gate.** Active read features are now checked twice: In the
  label before the MOS is read, and in the MOS `features_for_read` set after.
  Features lamzfs doesn't implement are refused by name (`raidz_expansion`,
  `longname`, `device_removal`, `draid`, `dynamic_gang_header`,
  `redacted_datasets`, `redaction_list_spill`) or as
  `feat_unknown_read_incompat`.
- **RAID-Z expansion.** An expanded RAID-Z keeps old blocks at their old
  width; such a pool is refused as `raidz_expansion`. Its label didn't decode
  at all before: The vendored nvlist decoder missed XDR's element count in
  front of every fixed-width array.
- **A native-encoded nvlist in a label panicked** (a `todo!()`); it's refused
  as an unknown encoding.
- **Uberblocks written during a RAID-Z expansion were skipped** (their
  `ub_raidz_reflow_info` wasn't decoded), which could select an older txg.
- **Gang blocks** are refused as `gang_block` instead of failing their
  checksum.

### Added

- **Large dnodes** (`dnodesize=auto` and up, Ubuntu's rpool): A file whose
  system-attribute bonus doesn't fit a 512-byte dnode used to fail with
  `dnode_decode`.
- **SHA-512 checksums** (OpenZFS's SHA-512/256), behind the new default
  `sha512` feature, which brings in `sha2` 0.11.
- Installer-shaped fixtures built by OpenZFS through the kernel module
  (`tests/fixtures/regen-installer.sh`): Proxmox VE's rpool, Ubuntu's rpool and
  bpool, a SHA-512 dataset, a stale mirror member, gang blocks, an encrypted
  sibling dataset, and the refused stripe, expanded RAID-Z and longname pools.
  Eight of the ten tests fail on 0.1.2.

### Changed

- `ruzstd` 0.8 to 0.9.1, which fixes RUSTSEC-2026-0344.
- CI runs weekly as well, and builds the library for `x86_64-unknown-uefi`.
- The README says the crate is MIT (the vendored rzfs decoders are MIT only),
  links the LamBoot site and docs, and LICENSE-APACHE carries the full license
  text.

## [0.1.2] - 2026-08-19

### Changed

- Bump `miniz_oxide` from 0.8 to 0.9 (the version carried in the Debian
  archive) and `sha2` (dev-dependency, oracle tests only) from 0.10 to 0.11.
  Both are dependency alignments with no functional change; the gzip oracle
  test still reads fixtures byte-exact.

## [0.1.1] - 2026-06-08

### Changed

- Bump the `lz4_flex` dependency from 0.11 to 0.13 (the version carried in the
  Debian archive); the `block::decompress_into` API is unchanged, so this is a
  dependency alignment with no functional change.

## [0.1.0] - 2026-06-06

First functional release: a `no_std` + `alloc`, read-only ZFS pool reader for
UEFI bootloaders. Read-only by construction — no write path, no `BlockWrite`.

### Added

- **Pool import**: vdev label parse, config nvlist (XDR) decode, uberblock-array
  scan with checksum selection, and the MOS-rooting block-pointer read.
- **Topologies**: single-disk, mirror (read any healthy child), and single-parity
  RAID-Z1 — including degraded-mode reads that reconstruct a missing or
  checksum-failing column from parity.
- **Dataset walk**: MOS object directory → DSL directory tree → a named dataset's
  object set → the ZPL master node and root directory.
- **Directory + path resolution**: micro and fat ZAP enumeration, ZPL directory
  listing, and recordsize-agnostic path resolution.
- **File read**: indirect block-pointer tree walk with hole (sparse) support and
  System-Attributes (SA) file-size decode.
- **Decompression**: `off`, `zle`, `lzjb`, `lz4`, `gzip`, and `zstd` (OpenZFS
  magicless frames), each behind a Cargo feature.
- **Checksums**: scalar Fletcher-2/4 and SHA-256 block verification.
- **Public API** over the `BlockRead` byte-source trait: `Zfs::import`,
  `pool_guid` / `pool_name` / `txg` / `member_count`, dataset enumeration
  (`datasets` / `child_datasets`), and dataset-scoped access — `read_dir` (any
  directory), `stat`, `exists`, `read` (full), and `read_at` (ranged).
- A `zfsdump` example and three `cargo-fuzz` harnesses (`import`, `walk`, `path`).

### Notes

- On-disk **decoders** are vendored from [rzfs](https://github.com/cybojanek/rzfs)
  (dual `GPL-2.0 OR MIT`; **MIT elected**); the orchestration is new lamzfs code.
  See [`NOTICE`](NOTICE).
- Scalar-only and `#![forbid(unsafe_code)]`. Out of scope for 0.1: encryption,
  RAID-Z2/3, dRAID, gang blocks, and any write path.
