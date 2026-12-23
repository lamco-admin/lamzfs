# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-22

### Breaking

- `Error`, `LabelReason`, `Location` and `EntryKind` are `#[non_exhaustive]`,
  so a later release can describe a new failure, layout or entry kind without
  breaking anyone. Add a wildcard arm where you match on them. A match with no
  wildcard stops compiling, which is the only change this asks of you.
- `Stat`, `DirEntry`, `PoolId` and `PoolMember` are `#[non_exhaustive]` too, so
  a later release can add a field. The first three are only ever returned, so
  match them with `..`. `PoolMember` is the one you build, so it has
  `PoolMember::new(reader, device_size_bytes)`, and a struct literal of it no
  longer compiles. Its fields stay public to read and change.
- `DirEntry::name` is no longer a `String` field. A directory entry's name is
  the bytes ZFS stored, and they aren't always UTF-8 (see Fixed), so
  `DirEntry::name()` returns `Option<&str>`, `None` for a name that isn't text,
  and `DirEntry::name_bytes()` returns the bytes. Code that read `entry.name`
  calls `entry.name()` and decides what to do with `None`.

### Added

- A pool whose only extra top-level vdev is a log vdev now opens and reads from
  its data vdev, where it was refused as `topo_multi_toplevel`. A log vdev holds
  only the intent log, never committed data. The log vdev is recognized only by
  its own label (`is_log: 1` in its `vdev_tree`, a disk, file or mirror of them,
  no removal or allocation-class key), so its member must be supplied. A data
  vdev's label names only itself and the child count, and a special or dedup
  vdev's label looks like a data vdev's, so every other top-level id needs a
  verifying label of this pool that says it's a log. A missing member, a second
  data, special or dedup vdev, a hole, or any flag it doesn't know still refuses
  as `topo_multi_toplevel`. Caveat: such a pool reads its last committed
  transaction group. Records that exist only in an unreplayed intent log aren't
  seen, as with any pool, and nothing reports them. Checked against pools
  OpenZFS 2.3.9 wrote.
- `Zfs::read_dir_raw`, `stat_raw`, `read_raw`, `read_at_raw` and `read_link_raw`
  take the path as byte components, so a file whose name isn't UTF-8 can be
  opened with the bytes `DirEntry::name_bytes` returned. The `&str` methods are
  unchanged and call them. Dataset paths stay `&str`, since ZFS only allows text
  in dataset names.
- `LabelReason::MemberMissing` (`label_member_missing`) and
  `LabelReason::DuplicateMember` (`label_duplicate_member`), described under
  Changed.
- Refusal tokens `tinyzap` and `draid_failure_domains` for the two OpenZFS 2.5
  features that aren't read-only compatible, `anyraid` for a pool with an
  AnyRAID vdev (in OpenZFS development builds), and `zap_micro_reserved`,
  described under Changed. Before, the three features were
  `feat_unknown_read_incompat`.
- A mirror or RAID-Z1 whose child is a `replacing` or `spare` node (a disk being
  replaced, or a hot spare standing in) now reads from the one device of that
  node that provably holds every block, where it counted as a missing member
  (`label_member_missing`, or `topo_raidz_degraded` for a RAID-Z1 column). That
  device is the node's first child, the original, and only when its label entry
  carries nothing but the plain keys (`type`, `id`, `guid`, `path`, `devid`,
  `phys_path`, `whole_disk`, `create_txg` and the per-vdev ZAP reference), so no
  `offline`, `faulted`, `removed`, `DTL`, `resilver_txg` or unknown key says it
  missed a write, and the node's second child is positively the one being filled
  (a disk with `resilver_txg`, or a spare marked `is_spare`). The second child
  is never read: a resilver may be unfinished, and the labels don't prove it
  finished. A node that doesn't fit (another child count, a nested node, a
  child that isn't a disk or file) has no source. When the only devices present
  are ones held back like that, the pool is refused with the new
  `UnsupportedTopology("topo_replace_incomplete")` instead of
  `label_member_missing` or `topo_raidz_degraded`. A pool whose spare took over
  from an offline disk reads from its other mirror member, or refuses when that
  is absent. Checked against pools OpenZFS 2.3.9 wrote: a mirror with a
  `replacing` child mid-resilver, a mirror with a spare in use, a finished
  replace, and a RAID-Z1 mid-replace, each with every member and every
  combination of members left out.
- `Zfs::bootfs` returns the pool's `bootfs` dataset as its path under the pool
  root (`[]` is the root dataset), or `None` when the property isn't set. It
  names the dataset by walking up from it, so a host with thousands of virtual
  machine disks opens its root dataset without listing them.
- `Zfs::read_link` returns a symlink's target as the bytes OpenZFS stored, at
  most `MAX_SYMLINK_BYTES` (4,096). It reads targets held in the bonus buffer,
  in a spill block, and after the znode in a dataset from before system
  attributes; a path that isn't a link is `NotASymlink`.

### Changed

- A mirror with a member missing or unreadable imports and reads from the
  members that are present, as RAID-Z1 already did, and every block still has to
  verify its checksum. `Zfs::import` refused it with `BadLabel(PoolGuidMismatch)`,
  though nothing was mismatched. A member with no readable label counts as
  missing, since nothing identifies it. When no member the pool lists is present
  the error is `BadLabel(MemberMissing)`. `PoolGuidMismatch` is no longer
  produced and stays so a match on it keeps compiling.
- A single-disk pool reads the member whose label carries the vdev's own GUID,
  not member 0, so an unrelated device handed in first doesn't decide the
  outcome.
- Two members that claim one device GUID of the pool (a disk cloned with `dd`,
  or one device handed in twice) are refused with `BadLabel(DuplicateMember)`
  for single-disk, mirror and RAID-Z1 pools. ZFS refuses to import such a set
  too, and the old code took whichever came first.
- A micro ZAP whose reserved header bytes are in use is
  `UnsupportedFeature("zap_micro_reserved")`, not `Inconsistent("zap_micro")`.
  OpenZFS 2.5's TinyZAP (`com.hpe:tinyzap`, not read-only compatible) reuses
  those bytes, and the block's checksum has already verified, so it's a newer
  layout and not damage. Nothing more is claimed about the format.
- `Zfs::datasets` lists breadth-first, as its documentation always said: The
  root dataset first, parents before children, depth never decreasing. It was
  depth-first, so code that depended on that order sees a different one.
  Siblings keep their directory ZAP's order, which is stable for a pool but
  unspecified.
- `MAX_DATASETS` is 8,192, up from 256. A Proxmox host with a zvol per virtual
  machine disk reached 256 and `datasets()` dropped the rest without saying so.
  Past the limit the deepest datasets are the ones left out, so
  `rpool/ROOT/pve-1` isn't lost to a thousand volumes under `rpool/data`.
- A pool whose newest config says it was destroyed is refused with
  `Unsupported("pool_destroyed")` by `Zfs::import` and `peek_pool_id`. Devices
  of a destroyed pool used to import and offer their old kernel. An exported
  pool still imports.
- A pool with `draid_failure_domains` active is refused as
  `UnsupportedFeature("draid_failure_domains")`, where the `draid` feature the
  pool also has active came first and named the refusal. A pool with only plain
  `draid` is still `draid`, and no other refusal changes its order.

### Fixed

- A file that OpenZFS 2.4 rewrote with `zfs rewrite -P` (feature
  `physical_rewrite`) reads. Its block pointers set the top bit of the first
  padding word, which the pointer decoder refused as `indirect_bp_decode`, so
  every block of such a file failed. That one bit is accepted now and any other
  padding bit is still refused. Found on a real 2.4.5 pool whose rewritten files
  now read byte for byte.
- A regular file's size is read through the dataset's system-attribute registry
  and layout, not from the second 8-byte slot of the attribute buffer. The old
  offset is right only while `ZPL_SIZE` is the second attribute, and a file
  whose attributes were rewritten later could have a size read from the wrong
  slot, which truncates or pads a kernel. Regular files in a dataset from before
  system attributes (ZPL version 4 or lower) used to fail with
  `UnsupportedFeature("sa_layout")`. They read now, with the size taken from the
  znode.
- A directory entry whose name isn't UTF-8 is never altered or hidden. A fat-ZAP
  name was listed with U+FFFD in place of each bad byte, so two different names
  looked alike and neither could be opened, and the same name in a micro ZAP
  failed the whole directory and every lookup beside it. Names are bytes end to
  end now, and a lookup compares bytes. The pool's own text ZAPs (feature lists,
  the dataset tree, the SA registry) still refuse a name that isn't UTF-8, with
  `Inconsistent("zap_name_utf8")`.
- A fat ZAP that declares more than 65,536 leaf blocks stopped its walk at block
  ID 65,535 without an error, so a later name read as not found. It's
  `Inconsistent("zap_blocks_cap")` now.
- RAID-Z1 blocks of two or more sectors failed with `ChecksumMismatch` in every
  odd mebibyte of the vdev, because parity and the first data column trade
  places there and the column map kept parity first. A kernel or initrd of a few
  megabytes hit it, and degraded reads were wrong in the same blocks. Pools
  that OpenZFS 2.3.9 wrote now read byte-exact, healthy and with each member
  missing in turn.
- Import trusted one label of one member. A zeroed or overwritten first label
  failed a sound pool with `BadLabel(BadChecksum)`, and a mirror member whose
  first label was bad wasn't found. Import and `peek_pool_id` now read all four
  labels of every member, take the config with the highest `txg`, and find a
  member by its GUID in any label.
- A pointer with no DVA but a birth time and sizes set, which OpenZFS writes
  for a freed or never-written range when `hole_birth` is active, failed with
  `Inconsistent("bp_no_readable_copy")`. It's a hole now at every level, so it
  reads as zeros in a file and ends no listing early.
- A large directory's listing stopped at the first leaf that read as a hole, so
  every later entry vanished without an error and a lookup reported the file as
  missing. The walk now covers every leaf the directory declares, up to 65,536.

### Hardening

- A ZAP block shorter than 8 bytes and a RAID-Z block offset near the top of
  the range panicked or overflowed. They're now `Inconsistent("zap_short")`
  and `Inconsistent("raidz_geom")`.
- A crafted directory leaf could claim a huge name and value over one shared
  chunk chain, so one 128 KiB block cost 275 MiB. A name is at most 1,024
  bytes, a value at most 64 KiB, one listing at most 32 MiB and 262,144
  entries; past a limit the error is `zap_entry_size`, `zap_bytes_cap` or
  `zap_entries_cap`, and running out of memory is `OutOfMemory`.
- The last eight production `unwrap`s read their fixed-size fields with
  `first_chunk` and `split_first_chunk`, so no library code unwraps. CI denies
  `unwrap`, `expect`, `panic!`, `todo!` and `unreachable!` in the library.
- The fuzz targets read sparse images of the real pools, and CI runs each
  target on every pull request and weekly instead of only building it. Test
  fixtures now include pools OpenZFS 2.3.9 wrote (RAID-Z1 with multi-MiB files,
  spill-block and pre-SA symlinks, 704 datasets with `bootfs`, a directory that
  lost leaves, a dedup pool, and RAID-Z1 pools with zeroed or destroyed
  labels), checked against `zdb`. The fixtures aren't in the published crate.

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
