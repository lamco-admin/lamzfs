//! `lamzfs`: A `no_std` + `alloc` **read-only** ZFS pool reader for UEFI
//! bootloaders.
//!
//! `lamzfs` reads kernels, initrds, and boot configuration directly from a ZFS
//! pool (the unencrypted `bpool` of an Ubuntu/Debian Root-on-ZFS install) without
//! the OpenZFS kernel module, without `std`, and without a GPL UEFI filesystem
//! driver. Scope is deliberately narrow: import a single /
//! mirror / raidz1 pool, walk to one dataset, read its files; reject everything
//! else with a typed error.
//!
//! The on-disk **decoders** are vendored from `rzfs`
//! (`github.com/cybojanek/rzfs`, dual `GPL-2.0 OR MIT`; **MIT elected**, see
//! `NOTICE`); the **orchestration** (pool import, vdev routing, dataset walk,
//! path resolve, file read with decompression) is new `lamzfs` code.
//!
//! Read-only by construction: no write path, no `BlockWrite`, no mutating call
//! site.

// `no_std` unless the `std` feature is on (which adds `impl std::error::Error`)
// or we are building the test harness (the oracle tests use `std`).
#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

extern crate alloc;

// ---------------------------------------------------------------------------
// Vendored rzfs decoders (MIT-elected; see NOTICE).
//
// These are ported near-verbatim from rzfs `lib/` and are intentionally exempt
// from lamzfs's strict lint set: they predate the lamboot pedantic/doc/comment
// conventions and are validated against the on-disk ZFS format, not restyled.
// All SIMD-accelerated (and therefore `unsafe`) paths are `cfg`-gated off, so
// the crate-level `forbid(unsafe_code)` holds. New lamzfs orchestration code
// (below) carries the full lint set.
// ---------------------------------------------------------------------------
macro_rules! vendored {
    ($($m:ident),+ $(,)?) => {
        $(
            #[allow(
                clippy::all,
                clippy::pedantic,
                clippy::nursery,
                clippy::restriction,
                missing_docs,
                unused,
                unreachable_pub,
                elided_lifetimes_in_paths,
                // The vendored subtree gates its SIMD paths behind feature names
                // (sha256-avx2, fletcher4-avx512f, …) that lamzfs does not
                // declare — those accelerators require `unsafe`, which the crate
                // forbids, so the gates are permanently-false and only the scalar
                // path compiles. Silence the resulting unknown-feature lint here.
                unexpected_cfgs
            )]
            mod $m;
        )+
    };
}
// NOTE: the rzfs `arch` module (x86 CPUID-based SIMD dispatch) is intentionally
// NOT compiled. Its only consumers are the SIMD checksum paths, which lamzfs
// gates off (scalar-only, see the features note in Cargo.toml). It also calls
// raw `__cpuid` intrinsics whose `unsafe`-ness varies by rustc version — leaving
// it out keeps `#![forbid(unsafe_code)]` robust across toolchains.
vendored!(checksum, compression, phys, util);

// ---------------------------------------------------------------------------
// New lamzfs orchestration (MIT OR Apache-2.0) — full lint set applies.
// ---------------------------------------------------------------------------
mod block_read;
mod cksum;
mod compress;
mod dataset;
mod error;
mod file;
mod pool;
mod symlink;
#[cfg(test)]
mod synthetic_pool;
mod vdev;
mod walk;

use alloc::{string::String, vec::Vec};

pub use block_read::{BlockRead, PoolMember};
pub use error::{Error, LabelReason, Location};

/// A struct literal of a `#[non_exhaustive]` type doesn't compile outside the
/// crate, so a later release can add a field without breaking a caller.
///
/// ```compile_fail,E0639
/// let _ = lamzfs::Stat { kind: lamzfs::EntryKind::Regular, size: 0 };
/// ```
///
/// ```compile_fail,E0639
/// let _ = lamzfs::PoolId { guid: 1, name: String::new() };
/// ```
///
/// ```compile_fail,E0639
/// let _ = lamzfs::DirEntry {
///     name: String::new(),
///     kind: lamzfs::EntryKind::Regular,
///     object_id: 1,
/// };
/// ```
///
/// ```compile_fail,E0639
/// struct Nothing;
/// impl lamzfs::BlockRead for Nothing {
///     type Error = ();
///     fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<(), ()> { Ok(()) }
/// }
/// let _ = lamzfs::PoolMember { reader: Nothing, device_size_bytes: 0 };
/// ```
#[cfg(doctest)]
struct NonExhaustiveStructs;

/// The kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link; [`Zfs::read_link`] returns its target.
    Symlink,
    /// Anything else (a device node, socket or FIFO).
    Other,
}

/// A directory entry: its name, its kind, and its object number within the
/// selected dataset.
///
/// A name is the bytes ZFS stored. ZFS only requires UTF-8 when the dataset sets
/// `utf8only`, and the default doesn't, so a name can be any bytes but NUL and
/// `/`. [`name`](Self::name) gives the text when there is some, and
/// [`name_bytes`](Self::name_bytes) always gives the bytes, which the `_raw`
/// methods of [`Zfs`] take back as a path component.
///
/// Only this crate builds one, and a later release can add a field, so match it
/// with `..`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DirEntry {
    name: Vec<u8>,
    /// What the entry is, from the file type in the directory's value.
    pub kind: EntryKind,
    /// The ZFS object number of the entry within its dataset.
    pub object_id: u64,
}

impl DirEntry {
    /// The entry's name as text, or `None` when the stored bytes aren't valid
    /// UTF-8. Nothing is replaced or dropped, so two different names never look
    /// alike.
    pub fn name(&self) -> Option<&str> {
        core::str::from_utf8(&self.name).ok()
    }

    /// The entry's name exactly as stored.
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }
}

/// ZPL packs the file type in the high bits of a directory-entry value and the
/// object number in the low 48 bits.
fn dirent_kind(value: u64) -> EntryKind {
    match value >> 60 {
        4 => EntryKind::Directory,
        8 => EntryKind::Regular,
        10 => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}
const DIRENT_OBJ_MASK: u64 = (1 << 48) - 1;

/// Metadata for a path within a dataset: its kind and, for a regular file, its
/// logical size in bytes (0 for non-files).
///
/// Only this crate builds one, and a later release can add a field, so match it
/// with `..`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stat {
    /// What the path is.
    pub kind: EntryKind,
    /// The logical size in bytes of a regular file, 0 for anything else.
    pub size: u64,
}

/// A pool's identity, read from a single member's label by [`peek_pool_id`]
/// without a full import — used to group members into pools before import.
///
/// Only this crate builds one, and a later release can add a field, so match it
/// with `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolId {
    /// The pool's GUID, the same for every member of the pool.
    pub guid: u64,
    /// The pool's name.
    pub name: String,
}

/// Read one member device's pool identity (`guid`, `name`) from its vdev label,
/// without importing the pool. A host may carry members of several pools; group
/// them by [`PoolId::guid`] and pass each group to [`Zfs::import`].
pub fn peek_pool_id<R: BlockRead>(
    member: &mut PoolMember<R>,
) -> core::result::Result<PoolId, Error> {
    let (guid, name) = pool::peek_pool_id(member)?;
    Ok(PoolId { guid, name })
}

/// An imported, read-only ZFS pool with one active dataset presented as a
/// single-rooted filesystem. Built by [`Zfs::import`].
pub struct Zfs<R: BlockRead> {
    members: Vec<PoolMember<R>>,
    pool: pool::ImportedPool,
}

impl<R: BlockRead> Zfs<R> {
    /// Import the pool from its member device(s): read the vdev label, build the
    /// topology (single / mirror / RAID-Z1), and select the active uberblock.
    /// Rejects an out-of-scope topology or a missing/corrupt label with a typed
    /// error.
    ///
    /// A mirror or RAID-Z1 with devices absent imports from the ones present.
    /// A pool whose devices aren't among `members` is
    /// [`LabelReason::MemberMissing`], and two members that claim one device
    /// GUID are [`LabelReason::DuplicateMember`].
    pub fn import(mut members: Vec<PoolMember<R>>) -> core::result::Result<Self, Error> {
        let pool = pool::import(&mut members)?;
        Ok(Self { members, pool })
    }

    /// The pool GUID (stable per pool) — surfaced as the volume `uuid()`.
    pub fn pool_guid(&self) -> u64 {
        self.pool.pool_guid
    }

    /// The pool name (e.g. `bpool`).
    pub fn pool_name(&self) -> &str {
        &self.pool.pool_name
    }

    /// The active uberblock's transaction group.
    pub fn txg(&self) -> u64 {
        self.pool.uberblock.txg
    }

    /// Member count (1 for a single disk, N for a mirror).
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// The immediate child datasets under `parent` (the child-directory
    /// components selecting a dataset; empty = the pool root). Internal datasets
    /// (`$ORIGIN`, …) are omitted.
    pub fn child_datasets(&mut self, parent: &[&str]) -> core::result::Result<Vec<String>, Error> {
        dataset::child_dataset_names(
            &mut self.members,
            &self.pool.topology,
            &self.pool.mos_dnode,
            self.pool.order,
            parent,
        )
    }

    /// Every dataset in the pool, as its path components under the pool root
    /// (the root dataset is the empty path `[]`).
    ///
    /// # Order
    ///
    /// Breadth-first, and that order is guaranteed: The root dataset comes
    /// first, every dataset comes before any of its children, and depth never
    /// decreases down the list (all datasets one level below the root, then all
    /// two levels below, and so on). Children of one parent are listed together
    /// in the order of the parent's directory ZAP; that order is stable for a
    /// given pool image but is not specified, and differs between pools. The
    /// order of siblings, and which siblings come first within a level, must
    /// not be relied on.
    ///
    /// # Limits
    ///
    /// The list is bounded by [`MAX_DATASETS`] and [`MAX_DATASET_DEPTH`], so a
    /// crafted DSL tree cannot drive unbounded work. A pool
    /// with more datasets than the limit loses the deepest ones; within the
    /// last level that fits, which datasets are kept follows the sibling order
    /// above and is unspecified. A subtree whose enumeration errors is skipped
    /// rather than aborting the whole listing. To find the dataset a pool boots
    /// from without listing the rest, use [`Zfs::bootfs`].
    pub fn datasets(&mut self) -> core::result::Result<Vec<Vec<String>>, Error> {
        Ok(collect_datasets(|parent| self.child_datasets(parent)))
    }

    /// The pool's `bootfs` dataset, as its path components under the pool root
    /// (`[]` is the root dataset itself), or `None` when the pool's `bootfs`
    /// property isn't set. The path is what the other methods take as
    /// `dataset_path`, so a bootloader can read the root dataset directly
    /// instead of listing every dataset first. The cost is the dataset's
    /// depth, not the pool's size. A property that names no dataset, or one
    /// that doesn't hang from the root dataset, is an error.
    pub fn bootfs(&mut self) -> core::result::Result<Option<Vec<String>>, Error> {
        dataset::bootfs_path(
            &mut self.members,
            &self.pool.topology,
            &self.pool.mos_dnode,
            self.pool.order,
        )
    }

    /// List a directory within a dataset. `dataset_path` is the child-directory
    /// components under the pool root selecting the dataset (e.g.
    /// `["BOOT", "ubuntu_x1"]`); `dir_path` is the directory within that
    /// dataset's ZPL filesystem (empty = the dataset's root directory).
    pub fn read_dir(
        &mut self,
        dataset_path: &[&str],
        dir_path: &[&str],
    ) -> core::result::Result<Vec<DirEntry>, Error> {
        self.read_dir_raw(dataset_path, &as_bytes(dir_path))
    }

    /// [`read_dir`](Self::read_dir) with `dir_path` as byte components, such as
    /// [`DirEntry::name_bytes`] returns. Dataset names are always text, so
    /// `dataset_path` stays `&str`. The `_raw` methods below do the same for
    /// their file or link path.
    pub fn read_dir_raw(
        &mut self,
        dataset_path: &[&str],
        dir_path: &[&[u8]],
    ) -> core::result::Result<Vec<DirEntry>, Error> {
        let order = self.pool.order;
        let ds = self.open_dataset(dataset_path)?;
        let dir_obj = if dir_path.is_empty() {
            dataset::root_dir_obj(&mut self.members, &self.pool.topology, &ds, order)?
        } else {
            let (obj, value) = dataset::resolve_path(
                &mut self.members,
                &self.pool.topology,
                &ds,
                order,
                dir_path,
            )?;
            if dirent_kind(value) != EntryKind::Directory {
                return Err(Error::NotADirectory);
            }
            obj
        };
        let entries =
            dataset::list_dir(&mut self.members, &self.pool.topology, &ds, dir_obj, order)?;
        Ok(entries
            .into_iter()
            .map(|(name, value)| DirEntry {
                name,
                kind: dirent_kind(value),
                object_id: value & DIRENT_OBJ_MASK,
            })
            .collect())
    }

    /// Stat a path within a dataset (empty `path` = the dataset root, a
    /// directory). Returns the entry kind and, for a regular file, its size.
    pub fn stat(
        &mut self,
        dataset_path: &[&str],
        path: &[&str],
    ) -> core::result::Result<Stat, Error> {
        self.stat_raw(dataset_path, &as_bytes(path))
    }

    /// [`stat`](Self::stat) with `path` as byte components.
    pub fn stat_raw(
        &mut self,
        dataset_path: &[&str],
        path: &[&[u8]],
    ) -> core::result::Result<Stat, Error> {
        let order = self.pool.order;
        let ds = self.open_dataset(dataset_path)?;
        if path.is_empty() {
            return Ok(Stat {
                kind: EntryKind::Directory,
                size: 0,
            });
        }
        let (obj, value) =
            dataset::resolve_path(&mut self.members, &self.pool.topology, &ds, order, path)?;
        let kind = dirent_kind(value);
        let size = if kind == EntryKind::Regular {
            let object = walk::read_object(
                &mut self.members,
                &self.pool.topology,
                &ds.meta_dnode,
                obj,
                order,
            )?;
            symlink::file_size(
                &mut self.members,
                &self.pool.topology,
                &ds,
                &object,
                obj,
                order,
            )?
        } else {
            0
        };
        Ok(Stat { kind, size })
    }

    /// Whether a path exists within a dataset. A genuine read error (corruption,
    /// I/O) still propagates; only "no such component" maps to `Ok(false)`.
    pub fn exists(
        &mut self,
        dataset_path: &[&str],
        path: &[&str],
    ) -> core::result::Result<bool, Error> {
        match self.stat(dataset_path, path) {
            Ok(_) => Ok(true),
            Err(Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Read a regular file's full contents from `dataset_path` at `file_path`
    /// (components within that dataset). Caps the allocation at
    /// [`MAX_FILE_BYTES`]; a hole reads as zeros.
    pub fn read(
        &mut self,
        dataset_path: &[&str],
        file_path: &[&str],
    ) -> core::result::Result<Vec<u8>, Error> {
        self.read_raw(dataset_path, &as_bytes(file_path))
    }

    /// [`read`](Self::read) with `file_path` as byte components.
    pub fn read_raw(
        &mut self,
        dataset_path: &[&str],
        file_path: &[&[u8]],
    ) -> core::result::Result<Vec<u8>, Error> {
        let order = self.pool.order;
        let ds = self.open_dataset(dataset_path)?;
        let (dnode, size) = self.regular_file(&ds, file_path)?;
        if size > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge {
                size,
                max: MAX_FILE_BYTES,
            });
        }
        let size = usize::try_from(size).map_err(|_| Error::FileTooLarge {
            size,
            max: MAX_FILE_BYTES,
        })?;
        file::read_dnode_range(
            &mut self.members,
            &self.pool.topology,
            &dnode,
            0,
            size,
            order,
        )
    }

    /// Read up to `len` bytes of a regular file starting at `offset` (the
    /// streaming path; a hole reads as zeros). The window is clamped to the file
    /// end, so a short read at EOF returns fewer than `len` bytes. A single
    /// window is itself bounded by [`MAX_FILE_BYTES`].
    pub fn read_at(
        &mut self,
        dataset_path: &[&str],
        file_path: &[&str],
        offset: u64,
        len: usize,
    ) -> core::result::Result<Vec<u8>, Error> {
        self.read_at_raw(dataset_path, &as_bytes(file_path), offset, len)
    }

    /// [`read_at`](Self::read_at) with `file_path` as byte components.
    pub fn read_at_raw(
        &mut self,
        dataset_path: &[&str],
        file_path: &[&[u8]],
        offset: u64,
        len: usize,
    ) -> core::result::Result<Vec<u8>, Error> {
        let order = self.pool.order;
        let ds = self.open_dataset(dataset_path)?;
        let (dnode, size) = self.regular_file(&ds, file_path)?;
        if offset >= size {
            return Ok(Vec::new());
        }
        let want = (len as u64).min(size - offset);
        if want > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge {
                size: want,
                max: MAX_FILE_BYTES,
            });
        }
        let want = usize::try_from(want).map_err(|_| Error::FileTooLarge {
            size: want,
            max: MAX_FILE_BYTES,
        })?;
        file::read_dnode_range(
            &mut self.members,
            &self.pool.topology,
            &dnode,
            offset,
            want,
            order,
        )
    }

    /// Read the target of the symlink at `link_path` within `dataset_path`: the
    /// target's bytes, without a terminating NUL, at most
    /// [`MAX_SYMLINK_BYTES`]. A path that isn't a symlink is
    /// [`Error::NotASymlink`]. The target is returned as stored, so it may be
    /// relative (to the link's directory) or absolute.
    pub fn read_link(
        &mut self,
        dataset_path: &[&str],
        link_path: &[&str],
    ) -> core::result::Result<Vec<u8>, Error> {
        self.read_link_raw(dataset_path, &as_bytes(link_path))
    }

    /// [`read_link`](Self::read_link) with `link_path` as byte components.
    pub fn read_link_raw(
        &mut self,
        dataset_path: &[&str],
        link_path: &[&[u8]],
    ) -> core::result::Result<Vec<u8>, Error> {
        let order = self.pool.order;
        let ds = self.open_dataset(dataset_path)?;
        if link_path.is_empty() {
            return Err(Error::NotASymlink);
        }
        let (obj, value) = dataset::resolve_path(
            &mut self.members,
            &self.pool.topology,
            &ds,
            order,
            link_path,
        )?;
        if dirent_kind(value) != EntryKind::Symlink {
            return Err(Error::NotASymlink);
        }
        let object = walk::read_object(
            &mut self.members,
            &self.pool.topology,
            &ds.meta_dnode,
            obj,
            order,
        )?;
        symlink::read_target(
            &mut self.members,
            &self.pool.topology,
            &ds,
            &object,
            obj,
            order,
        )
    }

    /// Walk the MOS + DSL to the dataset named by `dataset_path` and open its
    /// object set.
    fn open_dataset(
        &mut self,
        dataset_path: &[&str],
    ) -> core::result::Result<dataset::Dataset, Error> {
        dataset::open_dataset(
            &mut self.members,
            &self.pool.topology,
            &self.pool.mos_dnode,
            self.pool.order,
            dataset_path,
        )
    }

    /// Resolve `file_path` within an opened dataset to its dnode and logical
    /// size, rejecting a non-regular target.
    fn regular_file(
        &mut self,
        ds: &dataset::Dataset,
        file_path: &[&[u8]],
    ) -> core::result::Result<(crate::phys::Dnode, u64), Error> {
        let order = self.pool.order;
        let (obj, value) =
            dataset::resolve_path(&mut self.members, &self.pool.topology, ds, order, file_path)?;
        if dirent_kind(value) != EntryKind::Regular {
            return Err(Error::NotARegularFile);
        }
        let object = walk::read_object(
            &mut self.members,
            &self.pool.topology,
            &ds.meta_dnode,
            obj,
            order,
        )?;
        let size = symlink::file_size(
            &mut self.members,
            &self.pool.topology,
            ds,
            &object,
            obj,
            order,
        )?;
        Ok((object.dnode, size))
    }
}

fn as_bytes<'a>(path: &[&'a str]) -> Vec<&'a [u8]> {
    path.iter().map(|component| component.as_bytes()).collect()
}

/// Largest file [`Zfs::read`] will allocate up front. A hostile dnode can
/// declare a multi-GiB logical size while occupying almost no real blocks (a
/// holey file); this cap refuses the allocation rather than letting it abort the
/// boot.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Longest symlink target [`Zfs::read_link`] returns: `PATH_MAX`. OpenZFS
/// refuses to create a longer one, so a longer declared length is corrupt or
/// hostile.
pub const MAX_SYMLINK_BYTES: usize = 4096;

/// Upper bound on datasets returned by [`Zfs::datasets`] — a crafted DSL tree
/// cannot drive an unbounded enumeration. A host with many
/// virtual machine disks has thousands (one zvol each), so the bound sits well
/// above that.
pub const MAX_DATASETS: usize = 8192;

/// Upper bound on dataset nesting depth walked by [`Zfs::datasets`].
pub const MAX_DATASET_DEPTH: usize = 16;

/// Breadth-first walk of the dataset tree through `children_of`, which lists
/// the child names under a parent path. Stops at [`MAX_DATASETS`] entries and
/// never descends past [`MAX_DATASET_DEPTH`]; a parent whose children can't be
/// listed is skipped.
fn collect_datasets(
    mut children_of: impl FnMut(&[&str]) -> core::result::Result<Vec<String>, Error>,
) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = alloc::vec![Vec::new()];
    let mut next = 0;
    while let Some(parent) = out.get(next).cloned() {
        next += 1;
        if out.len() >= MAX_DATASETS || parent.len() >= MAX_DATASET_DEPTH {
            continue;
        }
        let parent_ref: Vec<&str> = parent.iter().map(String::as_str).collect();
        let Ok(children) = children_of(&parent_ref) else {
            continue;
        };
        for child in children {
            if out.len() >= MAX_DATASETS {
                break;
            }
            let mut path = parent.clone();
            path.push(child);
            out.push(path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| String::from(*s)).collect()
    }

    /// `rpool/ROOT/pve-1` beside `rpool/data` with a few thousand volumes, as
    /// on a host with many virtual machine disks.
    #[test]
    fn a_pool_with_thousands_of_volumes_still_lists_its_root_dataset() {
        let listed = collect_datasets(|parent| match parent {
            [] => Ok(names(&["data", "ROOT"])),
            ["ROOT"] => Ok(names(&["pve-1"])),
            ["data"] => Ok((0..3_000)
                .map(|i| alloc::format!("vm-{i}-disk-0"))
                .collect()),
            _ => Ok(Vec::new()),
        });
        assert_eq!(listed.len(), 3_004);
        assert!(listed.contains(&names(&["ROOT", "pve-1"])));
        assert_eq!(listed[0], Vec::<String>::new());
    }

    /// Past the limit it's the deepest datasets that go, never the ones near
    /// the root.
    #[test]
    fn the_order_is_breadth_first_with_parents_before_children() {
        let listed = collect_datasets(|parent| match parent {
            [] => Ok(names(&["b", "a"])),
            ["b"] => Ok(names(&["y", "x"])),
            ["a"] => Ok(names(&["z"])),
            ["b", "y"] => Ok(names(&["deep"])),
            _ => Ok(Vec::new()),
        });
        let expected: Vec<Vec<String>> = [
            &[][..],
            &["b"],
            &["a"],
            &["b", "y"],
            &["b", "x"],
            &["a", "z"],
            &["b", "y", "deep"],
        ]
        .iter()
        .map(|path| names(path))
        .collect();
        assert_eq!(listed, expected);
    }

    #[test]
    fn past_the_limit_the_shallow_datasets_are_kept() {
        let listed = collect_datasets(|parent| match parent {
            [] => Ok((0..100).map(|i| alloc::format!("top{i}")).collect()),
            [_] => Ok((0..1_000).map(|i| alloc::format!("vol{i}")).collect()),
            _ => Ok(Vec::new()),
        });
        assert_eq!(listed.len(), MAX_DATASETS);
        assert!(listed.iter().take(101).all(|path| path.len() <= 1));
    }

    #[test]
    fn nesting_stops_at_the_depth_limit_and_unlistable_parents_are_skipped() {
        let listed = collect_datasets(|parent| match parent {
            ["broken"] => Err(Error::NotFound { component: "x" }),
            [] => Ok(names(&["a", "broken"])),
            _ => Ok(names(&["n"])),
        });
        let deepest = listed.iter().map(Vec::len).max().unwrap();
        assert_eq!(deepest, MAX_DATASET_DEPTH);
        assert!(listed.contains(&names(&["broken"])));
        assert!(!listed.contains(&names(&["broken", "n"])));
    }
}
