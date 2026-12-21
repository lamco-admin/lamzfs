// SPDX-License-Identifier: MIT OR Apache-2.0
//! DSL traversal to a target dataset and its ZPL filesystem root (SPEC-LAMZFS
//! §3/§8.5): MOS object directory → root DSL directory → child directories by
//! name → the dataset's object set → the ZPL master node and root directory.

use alloc::{string::String, vec::Vec};

use crate::{
    block_read::{BlockRead, PoolMember},
    error::{Error, Location, Result},
    file::with_decoder,
    phys::{Dnode, DslDataSet, DslDirectory, EndianOrder},
    vdev::Topology,
    walk::{read_object, read_object_dnode, read_objset, zap_entries, zap_lookup},
};

/// Object 1 of the MOS — the object directory (a ZAP) mapping pool-level names.
const MOS_OBJECT_DIRECTORY: u64 = 1;
/// Object 1 of a filesystem object set — the ZPL master node (a ZAP).
const ZPL_MASTER_NODE: u64 = 1;

/// A mounted dataset: the meta-dnode of its object set (the dnode array for this
/// filesystem's objects).
pub(crate) struct Dataset {
    pub meta_dnode: Dnode,
}

/// Decode a DSL directory's `dsl_dir_phys` bonus from its dnode.
fn dsl_dir<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    mos: &Dnode,
    obj: u64,
    order: EndianOrder,
) -> Result<DslDirectory> {
    let object = read_object(members, topo, mos, obj, order)?;
    with_decoder(&object.bonus, order, DslDirectory::from_decoder).map_err(|_| {
        Error::Inconsistent {
            token: "dsl_dir",
            where_: Location::Dsl { obj },
        }
    })
}

/// Walk to the dataset named by `names` — child-directory components under the
/// root dataset (e.g. `["BOOT", "test"]`, the `DatasetSelector::Name` case) — and
/// open its object set.
pub(crate) fn open_dataset<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    mos: &Dnode,
    order: EndianOrder,
    names: &[&str],
) -> Result<Dataset> {
    let objdir = read_object_dnode(members, topo, mos, MOS_OBJECT_DIRECTORY, order)?;
    let mut dir_obj =
        zap_lookup(members, topo, &objdir, "root_dataset", order)?.ok_or(Error::NotFound {
            component: "root_dataset",
        })?;

    for name in names {
        let dir = dsl_dir(members, topo, mos, dir_obj, order)?;
        let child_zap = read_object_dnode(members, topo, mos, dir.child_directory_zap_obj, order)?;
        dir_obj = zap_lookup(members, topo, &child_zap, name, order)?.ok_or(Error::NotFound {
            component: "dataset",
        })?;
    }

    // The selected DSL directory → head dataset → dsl_dataset_phys → objset bp.
    let dir = dsl_dir(members, topo, mos, dir_obj, order)?;
    let ds_obj = dir.head_dataset_obj.ok_or(Error::NotFound {
        component: "head_dataset",
    })?;
    let ds_object = read_object(members, topo, mos, ds_obj, order)?;
    let ds = with_decoder(&ds_object.bonus, order, DslDataSet::from_decoder).map_err(|_| {
        Error::Inconsistent {
            token: "dsl_dataset",
            where_: Location::Dsl { obj: ds_obj },
        }
    })?;
    let bp = ds.block_pointer.ok_or(Error::Inconsistent {
        token: "dataset_no_bp",
        where_: Location::Dsl { obj: ds_obj },
    })?;
    let objset = read_objset(members, topo, &bp, order)?;
    Ok(Dataset {
        meta_dnode: objset.dnode,
    })
}

/// Names of the immediate child datasets under `parent` (the child-directory
/// components selecting a DSL directory; empty = the pool root dataset). Internal
/// datasets (`$ORIGIN`, `$MOS`, …) are filtered out. The child-directory ZAP maps
/// each child's name to its DSL directory object.
pub(crate) fn child_dataset_names<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    mos: &Dnode,
    order: EndianOrder,
    parent: &[&str],
) -> Result<Vec<String>> {
    let objdir = read_object_dnode(members, topo, mos, MOS_OBJECT_DIRECTORY, order)?;
    let mut dir_obj =
        zap_lookup(members, topo, &objdir, "root_dataset", order)?.ok_or(Error::NotFound {
            component: "root_dataset",
        })?;
    for name in parent {
        let dir = dsl_dir(members, topo, mos, dir_obj, order)?;
        let child_zap = read_object_dnode(members, topo, mos, dir.child_directory_zap_obj, order)?;
        dir_obj = zap_lookup(members, topo, &child_zap, name, order)?.ok_or(Error::NotFound {
            component: "dataset",
        })?;
    }
    let dir = dsl_dir(members, topo, mos, dir_obj, order)?;
    let child_zap = read_object_dnode(members, topo, mos, dir.child_directory_zap_obj, order)?;
    let names = zap_entries(members, topo, &child_zap, order)?
        .into_iter()
        .map(|(name, _obj)| name)
        .filter(|name| !name.starts_with('$'))
        .collect();
    Ok(names)
}

/// The path of the pool's `bootfs` dataset under the root dataset, or `None`
/// when the property isn't set. The property is the object number of the
/// dataset (in the pool's `pool_props` ZAP); the path is rebuilt by walking its
/// DSL directory up to the root and naming each directory in its parent's
/// child ZAP, so the cost is the depth, not the number of datasets.
pub(crate) fn bootfs_path<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    mos: &Dnode,
    order: EndianOrder,
) -> Result<Option<Vec<String>>> {
    let objdir = read_object_dnode(members, topo, mos, MOS_OBJECT_DIRECTORY, order)?;
    let Some(props_obj) = zap_lookup(members, topo, &objdir, "pool_props", order)? else {
        return Ok(None);
    };
    let props = read_object_dnode(members, topo, mos, props_obj, order)?;
    let ds_obj = match zap_lookup(members, topo, &props, "bootfs", order)? {
        None | Some(0) => return Ok(None),
        Some(obj) => obj,
    };
    let root =
        zap_lookup(members, topo, &objdir, "root_dataset", order)?.ok_or(Error::NotFound {
            component: "root_dataset",
        })?;

    let ds_object = read_object(members, topo, mos, ds_obj, order)?;
    let ds = with_decoder(&ds_object.bonus, order, DslDataSet::from_decoder).map_err(|_| {
        Error::Inconsistent {
            token: "dsl_dataset",
            where_: Location::Dsl { obj: ds_obj },
        }
    })?;

    let mut path = Vec::new();
    let mut dir_obj = ds.dir_obj;
    while dir_obj != root {
        if path.len() >= crate::MAX_DATASET_DEPTH {
            return Err(Error::Inconsistent {
                token: "bootfs_depth",
                where_: Location::Dsl { obj: dir_obj },
            });
        }
        let dir = dsl_dir(members, topo, mos, dir_obj, order)?;
        let parent_obj = dir.parent_directory_obj.ok_or(Error::Inconsistent {
            token: "bootfs_orphan",
            where_: Location::Dsl { obj: dir_obj },
        })?;
        let parent = dsl_dir(members, topo, mos, parent_obj, order)?;
        let siblings =
            read_object_dnode(members, topo, mos, parent.child_directory_zap_obj, order)?;
        let name = zap_entries(members, topo, &siblings, order)?
            .into_iter()
            .find(|(_, obj)| *obj == dir_obj)
            .map(|(name, _)| name)
            .ok_or(Error::NotFound {
                component: "bootfs_name",
            })?;
        path.push(name);
        dir_obj = parent_obj;
    }
    path.reverse();
    Ok(Some(path))
}

/// The dataset's ZPL root directory object number (from the master node's `ROOT`).
pub(crate) fn root_dir_obj<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    dataset: &Dataset,
    order: EndianOrder,
) -> Result<u64> {
    let master = read_object_dnode(members, topo, &dataset.meta_dnode, ZPL_MASTER_NODE, order)?;
    zap_lookup(members, topo, &master, "ROOT", order)?.ok_or(Error::NotFound { component: "ROOT" })
}

/// List a directory object's entries: `(name, value)` where the ZPL packs the
/// object number in the low 48 bits and the file type in the high bits.
pub(crate) fn list_dir<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    dataset: &Dataset,
    dir_obj: u64,
    order: EndianOrder,
) -> Result<Vec<(String, u64)>> {
    let dir = read_object_dnode(members, topo, &dataset.meta_dnode, dir_obj, order)?;
    zap_entries(members, topo, &dir, order)
}

/// ZPL packs the object number in the low 48 bits of a directory-entry value.
const DIRENT_OBJ_MASK: u64 = (1 << 48) - 1;

/// Resolve `components` from the dataset's ZPL root to the final entry, returning
/// `(object_number, dirent_value)` (the value carries the type in its high bits).
/// Each non-final component must be a directory.
pub(crate) fn resolve_path<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    dataset: &Dataset,
    order: EndianOrder,
    components: &[&str],
) -> Result<(u64, u64)> {
    let mut dir_obj = root_dir_obj(members, topo, dataset, order)?;
    let mut result = None;
    for (i, comp) in components.iter().enumerate() {
        let dir = read_object_dnode(members, topo, &dataset.meta_dnode, dir_obj, order)?;
        let value = zap_lookup(members, topo, &dir, comp, order)?
            .ok_or(Error::NotFound { component: "path" })?;
        let obj = value & DIRENT_OBJ_MASK;
        if i + 1 == components.len() {
            result = Some((obj, value));
        } else {
            dir_obj = obj; // descend (a non-final component must be a directory)
        }
    }
    result.ok_or(Error::NotFound {
        component: "empty_path",
    })
}

/// SA (System Attributes) bonus magic (`0x2F505A`).
const SA_MAGIC: u32 = 0x002F_505A;
/// Byte offset of `ZPL_SIZE` within the SA data. ZFS `zfs_mknode` writes znode
/// attributes in a fixed creation order whose first two are always `ZPL_MODE`
/// (8 bytes) then `ZPL_SIZE` — verified against the on-disk SA LAYOUTS (layout 2
/// = [MODE, SIZE, GEN, UID, GID, …]). So `SIZE` is at SA-data offset 8 for every
/// file/dir/symlink layout, regardless of the variable-length DACL that follows.
/// (A general SA_ATTRS layout walk is a later refinement; this fixed offset is
/// correct for any stock ZFS-created file.)
const SA_SIZE_OFFSET_STD: usize = 8;

/// Extract a regular file's logical size from its SA bonus buffer. v0.1 assumes
/// the standard ZPL attribute layout (the only one a stock `/boot` file uses);
/// parsing the SA_ATTRS registry for arbitrary layouts is a later refinement.
pub(crate) fn sa_file_size(bonus: &[u8], order: EndianOrder) -> Result<u64> {
    let unsupported = Error::UnsupportedFeature("sa_layout");
    let magic_bytes = bonus.first_chunk::<4>().ok_or(unsupported.clone())?;
    let magic = match order {
        EndianOrder::Big => u32::from_be_bytes(*magic_bytes),
        EndianOrder::Little => u32::from_le_bytes(*magic_bytes),
    };
    if magic != SA_MAGIC {
        return Err(unsupported);
    }
    let info_bytes = bonus
        .get(4..)
        .and_then(<[u8]>::first_chunk::<2>)
        .ok_or(unsupported.clone())?;
    let layout_info = match order {
        EndianOrder::Big => u16::from_be_bytes(*info_bytes),
        EndianOrder::Little => u16::from_le_bytes(*info_bytes),
    };
    // High 6 bits of layout_info hold the SA header size in 8-byte units.
    let hdrsz = usize::from((layout_info >> 10) & 0x3f) * 8;
    let off = hdrsz + SA_SIZE_OFFSET_STD;
    let size_bytes = bonus
        .get(off..)
        .and_then(<[u8]>::first_chunk::<8>)
        .ok_or(unsupported)?;
    Ok(match order {
        EndianOrder::Big => u64::from_be_bytes(*size_bytes),
        EndianOrder::Little => u64::from_le_bytes(*size_bytes),
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::synthetic_pool::{dnode, dnode_bytes, micro_zap, Image, SyntheticPool};

    const LITTLE: EndianOrder = EndianOrder::Little;

    fn words(values: &[u64]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    /// `dsl_dir_phys`: Only the head dataset, parent and child ZAP matter here.
    fn dsl_dir_bonus(head: u64, parent: u64, child_zap: u64) -> Vec<u8> {
        let mut bonus = words(&[0, head, parent, 0, child_zap, 0, 0, 0, 0, 0, 99]);
        bonus.resize(256, 0);
        bonus
    }

    /// `dsl_dataset_phys` of a dataset that hangs from directory `dir`; the
    /// block pointer after the counters is a hole.
    fn dsl_dataset_bonus(dir: u64) -> Vec<u8> {
        let mut bonus = words(&[dir]);
        bonus.resize(128 + 128 + 64, 0);
        bonus
    }

    /// A MOS shaped like a Proxmox pool: the root directory (object 2) has
    /// `ROOT` (6) and `data` (8), `ROOT` has `pve-1` (9, dataset 11), and
    /// `pool_props` (3) holds `props`.
    fn proxmox_mos(props: &[(&str, u64)]) -> (Vec<PoolMember<Image>>, Topology, Dnode) {
        let mut pool = SyntheticPool::new();
        let zap = |pool: &mut SyntheticPool, entries: &[(&str, u64)]| {
            let block = micro_zap(entries);
            let bp = pool.block_pointer(&block, 13, 0);
            dnode_bytes(13, &[bp], 1, 14, (block.len() / 512) as u16, 0, (0, &[]))
        };
        let with_bonus = |kind: u8, bonus: &[u8]| dnode_bytes(12, &[], 1, 14, 32, 0, (kind, bonus));
        let mut objects = vec![vec![0u8; 512]; 16];
        objects[1] = zap(&mut pool, &[("root_dataset", 2), ("pool_props", 3)]);
        objects[2] = with_bonus(12, &dsl_dir_bonus(4, 0, 5));
        objects[3] = zap(&mut pool, props);
        objects[5] = zap(&mut pool, &[("ROOT", 6), ("data", 8), ("$MOS", 15)]);
        objects[6] = with_bonus(12, &dsl_dir_bonus(0, 2, 7));
        objects[7] = zap(&mut pool, &[("pve-1", 9)]);
        objects[8] = with_bonus(12, &dsl_dir_bonus(0, 2, 13));
        objects[9] = with_bonus(12, &dsl_dir_bonus(11, 6, 12));
        objects[11] = with_bonus(16, &dsl_dataset_bonus(9));
        objects[12] = zap(&mut pool, &[]);
        objects[13] = zap(&mut pool, &[("vm-100-disk-0", 14)]);
        objects[4] = with_bonus(16, &dsl_dataset_bonus(2));
        let array: Vec<u8> = objects.concat();
        let bp = pool.block_pointer(&array, 10, 0);
        let mos = dnode(10, &[bp], 1, 14, (array.len() / 512) as u16, 0);
        let (members, topo) = pool.single_vdev();
        (members, topo, mos)
    }

    fn bootfs(props: &[(&str, u64)]) -> Result<Option<Vec<String>>> {
        let (mut members, topo, mos) = proxmox_mos(props);
        bootfs_path(&mut members, &topo, &mos, LITTLE)
    }

    #[test]
    fn bootfs_names_the_dataset_without_listing_the_others() {
        assert_eq!(
            bootfs(&[("ashift", 12), ("bootfs", 11)]).unwrap(),
            Some(vec![String::from("ROOT"), String::from("pve-1")])
        );
    }

    #[test]
    fn bootfs_on_the_root_dataset_is_the_empty_path() {
        assert_eq!(bootfs(&[("bootfs", 4)]).unwrap(), Some(Vec::new()));
    }

    #[test]
    fn an_unset_or_cleared_bootfs_is_none() {
        assert_eq!(bootfs(&[("ashift", 12)]).unwrap(), None);
        assert_eq!(bootfs(&[("bootfs", 0)]).unwrap(), None);
    }

    #[test]
    fn a_bootfs_that_names_no_dataset_is_an_error() {
        assert!(bootfs(&[("bootfs", 7)]).is_err());
        assert!(bootfs(&[("bootfs", 99)]).is_err());
    }
}
