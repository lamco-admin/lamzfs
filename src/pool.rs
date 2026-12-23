// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pool import: read a member's vdev label, decode the config
//! nvlist, build the topology, and select the active uberblock (whose block
//! pointer roots the Meta Object Set).

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};

use crate::{
    block_read::{read_exact, BlockRead, PoolMember},
    checksum::{Sha256, Sha256Implementation},
    error::{Error, LabelReason, Location, Result},
    phys::{Dnode, EndianOrder, LabelNvPairs, NvList, UberBlock},
    vdev::{Layout, Topology},
    walk::{read_object_dnode, read_objset, zap_entries, zap_lookup, zap_lookup_bytes},
};

/// Byte offset of the NvPairs region within a label: blank (8 KiB) + boot header
/// (8 KiB).
const L0_NVPAIRS_BYTE: u64 = 16 * 1024;
/// Size of one vdev label; a leaf carries four, two at each end.
const LABEL_SIZE: u64 = 256 * 1024;
/// Offset of the uberblock array within a label (after blank + boot header +
/// nvpairs).
const LABEL_UBERBLOCK_OFFSET: u64 = 128 * 1024;
/// Object 1 of the MOS: the object directory, which names `features_for_read`.
const MOS_OBJECT_DIRECTORY: u64 = 1;
/// Total size of the uberblock array region in a label.
const UBERBLOCK_ARRAY_SIZE: usize = 128 * 1024;
/// `VDEV_UBERBLOCK_SHIFT` floor: an uberblock slot is at least 1 KiB.
const UBERBLOCK_SHIFT_MIN: u8 = 10;
/// `MAX_UBERBLOCK_SHIFT` ceiling: ZFS caps an uberblock slot at 8 KiB regardless
/// of `ashift`. The slot size is `clamp(ashift, MIN, MAX)` — keeping the ceiling
/// both matches ZFS's offsets for large-ashift pools and bounds `1 << shift`
/// against a hostile `ashift` (a `usize` shift `>= 64` panics).
const UBERBLOCK_SHIFT_MAX: u8 = 13;

/// An imported pool with its active uberblock and resolved topology. The
/// uberblock's `ptr` roots the MOS.
pub(crate) struct ImportedPool {
    pub pool_guid: u64,
    pub pool_name: String,
    pub topology: Topology,
    pub uberblock: UberBlock,
    /// The Meta Object Set's meta-dnode (the MOS dnode array), read from the
    /// active uberblock's block pointer. Roots the DSL walk.
    pub mos_dnode: Dnode,
    /// The pool's byte order (from the rooting block pointer), used for every
    /// subsequent objset/dnode/ZAP decode.
    pub order: EndianOrder,
}

/// Read one member's pool identity (`guid`, `name`) from its vdev label config
/// nvlist, without importing the pool — for grouping members into pools before
/// import (a host may carry members of several pools).
pub(crate) fn peek_pool_id<R: BlockRead>(member: &mut PoolMember<R>) -> Result<(u64, String)> {
    let mut sha = Sha256::new(Sha256Implementation::Generic).map_err(|_| Error::Inconsistent {
        token: "sha_init",
        where_: Location::Uberblock,
    })?;
    let payload = pool_config(core::slice::from_mut(member), &mut sha)?;
    let config =
        NvList::from_bytes(&payload).map_err(|_| Error::BadLabel(LabelReason::BadMagic))?;
    let guid = nv_u64(&config, "pool_guid")?;
    let name = nv_str(&config, "name")?.into();
    Ok((guid, name))
}

/// Import the pool from its member device(s): decode the newest config nvlist
/// any member's labels hold, build the topology, and select the active
/// uberblock.
pub(crate) fn import<R: BlockRead>(members: &mut [PoolMember<R>]) -> Result<ImportedPool> {
    if members.is_empty() {
        return Err(Error::BadLabel(LabelReason::NoLabels));
    }
    let mut sha = Sha256::new(Sha256Implementation::Generic).map_err(|_| Error::Inconsistent {
        token: "sha_init",
        where_: Location::Uberblock,
    })?;

    // Decode the pool's config nvlist into owned values (the borrow of the label
    // buffer ends with this block).
    let (pool_guid, pool_name, ashift, mut topology) = {
        let payload = pool_config(members, &mut sha)?;
        let config =
            NvList::from_bytes(&payload).map_err(|_| Error::BadLabel(LabelReason::BadMagic))?;

        // The label lists the active features the MOS itself depends on, so
        // they're checked before any MOS block is read.
        if nv_has(&config, "features_for_read")? {
            let label_features = nv_nvlist(&config, "features_for_read")?;
            let mut names = Vec::new();
            for pair in &label_features {
                let pair = pair.map_err(|_| Error::Inconsistent {
                    token: "nv_decode",
                    where_: Location::Vdev { guid: 0 },
                })?;
                names.push(pair.name);
            }
            check_read_features(names)?;
        }
        // With log vdevs beside it, the data vdev's own label holds the tree.
        let data_payload = if has_several_top_level_vdevs(&config)? {
            Some(data_config_beside_log_vdevs(members, &config, &mut sha)?)
        } else {
            None
        };
        let config = match &data_payload {
            Some(data) => {
                NvList::from_bytes(data).map_err(|_| Error::BadLabel(LabelReason::BadMagic))?
            }
            None => config,
        };
        let pool_guid = nv_u64(&config, "pool_guid")?;
        let pool_name = nv_str(&config, "name")?.into();
        let vtree = nv_nvlist(&config, "vdev_tree")?;
        let ashift = u8::try_from(nv_u64(&vtree, "ashift")?).unwrap_or(UBERBLOCK_SHIFT_MIN);
        let topology = Topology {
            layout: build_topology(&vtree, members, &mut sha)?,
            checksum_salt: None,
        };
        (pool_guid, pool_name, ashift, topology)
    };

    let uberblock = select_uberblock(members, &topology, ashift, &mut sha)?;
    // Non-zero while a RAID-Z expansion is moving data: Blocks then have two
    // geometries, which this reader doesn't model.
    if uberblock.raidz_reflow_info != 0 {
        return Err(Error::UnsupportedFeature("raidz_expansion"));
    }

    // Read the MOS rooted at the active uberblock, in the pool's byte order.
    let order = uberblock.ptr.order();
    let mos = read_objset(members, &topology, &uberblock.ptr, order)?;
    let objdir = read_object_dnode(members, &topology, &mos.dnode, MOS_OBJECT_DIRECTORY, order)?;
    check_mos_features(members, &topology, &mos.dnode, &objdir, order)?;
    topology.checksum_salt = checksum_salt(members, &topology, &objdir, order)?;

    Ok(ImportedPool {
        pool_guid,
        pool_name,
        topology,
        uberblock,
        mos_dnode: mos.dnode,
        order,
    })
}

/// `POOL_STATE_DESTROYED` in a label's `state`: `zpool destroy` marks every
/// label, and the devices may since have been reused.
const POOL_STATE_DESTROYED: u64 = 2;

/// Every label of `member` whose config nvlist verifies, as its payload bytes, in
/// label order (L0, L1, then the two at the end of the device). Also the first
/// error met, for the caller to report when no label verifies. A label is
/// skipped, not fatal: Any one of the four can be overwritten by a partition
/// table, a boot block or a crash mid-update.
fn read_config_labels<R: BlockRead>(
    member: &mut PoolMember<R>,
    sha: &mut Sha256,
) -> (Vec<Vec<u8>>, Option<Error>) {
    let mut found = Vec::new();
    let mut first_error = None;
    for label in label_offsets(member.device_size_bytes) {
        let at = label + L0_NVPAIRS_BYTE;
        let mut buf = vec![0u8; LabelNvPairs::SIZE];
        let verdict =
            read_exact(&mut member.reader, at, &mut buf, 0, "io_nvpairs").and_then(|()| {
                // The checksum is seeded with the region's sector offset.
                let nvp = LabelNvPairs::from_bytes(&buf, at >> 9, sha)
                    .map_err(|_| Error::BadLabel(LabelReason::BadChecksum))?;
                NvList::from_bytes(nvp.payload)
                    .map_err(|_| Error::BadLabel(LabelReason::BadMagic))?;
                Ok(nvp.payload.to_vec())
            });
        match verdict {
            Ok(payload) => found.push(payload),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    (found, first_error)
}

/// The pool's config: of every verifying label on every member, the one with the
/// highest `txg` (the earliest wins a tie, but a destroyed one wins it over a
/// live one). Labels of another pool than the first one found are ignored. A
/// pool whose newest config says destroyed isn't imported.
fn pool_config<R: BlockRead>(members: &mut [PoolMember<R>], sha: &mut Sha256) -> Result<Vec<u8>> {
    let mut first_error = None;
    let mut pool = None;
    let mut best: Option<((u64, bool), Vec<u8>)> = None;
    for member in members.iter_mut() {
        let (labels, error) = read_config_labels(member, sha);
        if first_error.is_none() {
            first_error = error;
        }
        for payload in labels {
            let Ok(config) = NvList::from_bytes(&payload) else {
                continue;
            };
            let Ok(guid) = nv_u64(&config, "pool_guid") else {
                continue;
            };
            if *pool.get_or_insert(guid) != guid {
                continue;
            }
            let txg = nv_u64(&config, "txg").unwrap_or(0);
            let destroyed = nv_u64(&config, "state").is_ok_and(|s| s == POOL_STATE_DESTROYED);
            if best
                .as_ref()
                .is_none_or(|(rank, _)| (txg, destroyed) > *rank)
            {
                best = Some(((txg, destroyed), payload));
            }
        }
    }
    match best {
        Some(((_, true), _)) => Err(Error::Unsupported("pool_destroyed")),
        Some((_, payload)) => Ok(payload),
        None => Err(first_error.unwrap_or(Error::BadLabel(LabelReason::NoLabels))),
    }
}

/// Each top-level vdev routes its own DVAs and this reader follows one, so a
/// pool with another count needs [`data_config_beside_log_vdevs`] to say whether
/// the rest only hold the intent log.
fn has_several_top_level_vdevs(config: &NvList<'_>) -> Result<bool> {
    Ok(nv_has(config, "vdev_children")? && nv_u64(config, "vdev_children")? != 1)
}

/// What a label's `vdev_tree` says its top-level vdev is for.
#[derive(Debug, PartialEq, Eq)]
enum TopLevelRole {
    Data,
    Log,
    Other,
}

/// `POOL_STATE_ACTIVE` and `POOL_STATE_EXPORTED`: the states of a label that
/// belongs to a pool's own vdev. Spare, cache and destroyed labels say neither.
fn label_state_is_pool_member(config: &NvList<'_>) -> bool {
    nv_u64(config, "state").is_ok_and(|s| s <= 1)
}

/// Keys that mark a top-level vdev as something other than plain storage or a
/// log: an allocation class, a removal in progress or finished, a RAID-Z
/// expansion.
const NON_LOG_VDEV_KEYS: [&str; 8] = [
    "alloc_bias",
    "removing",
    "removed",
    "indirect_object",
    "indirect_births",
    "obsolete_sm_object",
    "raidz_expanding",
    "raidz_expand_txgs",
];

/// Classify a label's `vdev_tree`. A label only describes its own top-level
/// vdev, and in the real pools a special or dedup vdev's tree reads exactly like
/// a data vdev's (`is_log: 0`, no class key), so the only positive answer is a
/// log: `is_log: 1`, a plain disk, file or mirror of them, and no key that marks
/// a removal or a class. Anything unclear is `Other`.
fn top_level_role(vtree: &NvList<'_>) -> TopLevelRole {
    role_of_vdev_tree(vtree).unwrap_or(TopLevelRole::Other)
}

fn role_of_vdev_tree(vtree: &NvList<'_>) -> Result<TopLevelRole> {
    let Ok(vtype) = nv_str(vtree, "type") else {
        return Ok(TopLevelRole::Other);
    };
    let is_log = if nv_has(vtree, "is_log")? {
        nv_u64(vtree, "is_log")?
    } else {
        0
    };
    for key in NON_LOG_VDEV_KEYS {
        if nv_has(vtree, key)? {
            return Ok(TopLevelRole::Other);
        }
    }
    match (is_log, vtype) {
        (0, "disk" | "file" | "mirror" | "raidz" | "draid") => Ok(TopLevelRole::Data),
        (1, "disk" | "file") => Ok(TopLevelRole::Log),
        (1, "mirror") => {
            let Ok(pair) = nv_find(vtree, "children") else {
                return Ok(TopLevelRole::Other);
            };
            let Ok(children) = pair.get_nv_list_array() else {
                return Ok(TopLevelRole::Other);
            };
            if children.is_empty() {
                return Ok(TopLevelRole::Other);
            }
            for child in children.iter() {
                let Ok(child) = child else {
                    return Ok(TopLevelRole::Other);
                };
                if !matches!(nv_str(&child, "type"), Ok("disk" | "file")) {
                    return Ok(TopLevelRole::Other);
                }
            }
            Ok(TopLevelRole::Log)
        }
        _ => Ok(TopLevelRole::Other),
    }
}

/// For a pool with `vdev_children` above one: the config label of its single
/// data top-level vdev, provided every other top-level vdev is positively a log
/// vdev. A log vdev holds only the intent log, never committed data, so reading
/// the data vdev alone sees the pool as of its last transaction group (records
/// still in an unreplayed log aren't seen, as with any pool).
///
/// A data member's label names only its own subtree and the child count, so
/// each of the other top-level ids needs a verifying label of this pool among
/// the supplied members, saying it's a log. A missing member, a second data,
/// special or dedup vdev, a hole, or a conflict between labels of one id is
/// `topo_multi_toplevel`, as before.
fn data_config_beside_log_vdevs<R: BlockRead>(
    members: &mut [PoolMember<R>],
    best: &NvList<'_>,
    sha: &mut Sha256,
) -> Result<Vec<u8>> {
    const REFUSED: Error = Error::UnsupportedTopology("topo_multi_toplevel");
    let pool_guid = nv_u64(best, "pool_guid")?;
    let children = nv_u64(best, "vdev_children")?;

    let mut newest: BTreeMap<u64, (u64, TopLevelRole, Vec<u8>)> = BTreeMap::new();
    for member in members.iter_mut() {
        for payload in read_config_labels(member, sha).0 {
            let Ok(config) = NvList::from_bytes(&payload) else {
                continue;
            };
            if !matches!(nv_u64(&config, "pool_guid"), Ok(g) if g == pool_guid)
                || !label_state_is_pool_member(&config)
            {
                continue;
            }
            let Ok(vtree) = nv_nvlist(&config, "vdev_tree") else {
                continue;
            };
            let Ok(id) = nv_u64(&vtree, "id") else {
                continue;
            };
            // The label's own top-level `is_log`, when present, must agree.
            let mut role = top_level_role(&vtree);
            if nv_has(&config, "is_log").unwrap_or(true)
                && !matches!(nv_u64(&config, "is_log"), Ok(l) if (l == 1) == (role == TopLevelRole::Log))
            {
                role = TopLevelRole::Other;
            }
            if !matches!(nv_u64(&config, "vdev_children"), Ok(n) if n == children) || id >= children
            {
                return Err(REFUSED);
            }
            let txg = nv_u64(&config, "txg").unwrap_or(0);
            match newest.get(&id) {
                Some((seen, seen_role, _)) if *seen == txg && *seen_role != role => {
                    return Err(REFUSED);
                }
                Some((seen, ..)) if *seen >= txg => {}
                _ => {
                    newest.insert(id, (txg, role, payload));
                }
            }
        }
    }

    if newest.len() as u64 != children {
        return Err(REFUSED);
    }
    let mut data = None;
    for (role, payload) in newest
        .into_values()
        .map(|(_, role, payload)| (role, payload))
    {
        match role {
            TopLevelRole::Log => {}
            TopLevelRole::Data if data.is_none() => data = Some(payload),
            _ => return Err(REFUSED),
        }
    }
    data.ok_or(REFUSED)
}

/// Build the topology from the config `vdev_tree`: a single leaf, a mirror or a
/// single-parity raidz. Everything else is refused.
///
/// A mirror or RAID-Z1 child with no member behind it is a degraded pool, not an
/// error: The reads verify each block's checksum, so they use whatever is
/// present. Only a mirror with no child present, or a device GUID that two
/// members claim, stops the import.
fn build_topology<R: BlockRead>(
    vtree: &NvList<'_>,
    members: &mut [PoolMember<R>],
    sha: &mut Sha256,
) -> Result<Layout> {
    let vtype = nv_str(vtree, "type")?;
    match vtype {
        "disk" | "file" => {
            let guid = nv_u64(vtree, "guid")?;
            let member = find_member_by_guid(members, guid, sha)?
                .ok_or(Error::BadLabel(LabelReason::MemberMissing))?;
            Ok(Layout::Single(member))
        }
        "mirror" => {
            let mut idx = Vec::new();
            for guid in nv_child_guids(vtree)? {
                idx.extend(find_member_by_guid(members, guid, sha)?);
            }
            if idx.is_empty() {
                return Err(Error::BadLabel(LabelReason::MemberMissing));
            }
            Ok(Layout::Mirror(idx))
        }
        "raidz" => {
            let nparity = nv_u64(vtree, "nparity").unwrap_or(1);
            if nparity != 1 {
                return Err(Error::UnsupportedTopology("topo_raidz_multiparity"));
            }
            // An expanded RAID-Z keeps blocks written before each expansion
            // at their old width; the label records when it happened.
            if nv_has(vtree, "raidz_expand_txgs")? || nv_has(vtree, "raidz_expanding")? {
                return Err(Error::UnsupportedFeature("raidz_expansion"));
            }
            let ashift = u8::try_from(nv_u64(vtree, "ashift")?).unwrap_or(9);
            let children = nv_child_guids(vtree)?;
            let mut idx = Vec::with_capacity(children.len());
            let mut present = 0usize;
            for guid in children {
                let m = find_member_by_guid(members, guid, sha)?;
                if m.is_some() {
                    present += 1;
                }
                idx.push(m);
            }
            // raidz1 needs all but at most one column present to read (parity
            // reconstructs the missing one).
            if present + 1 < idx.len() {
                return Err(Error::UnsupportedTopology("topo_raidz_degraded"));
            }
            Ok(Layout::RaidZ1 {
                children: idx,
                ashift,
            })
        }
        "draid" => Err(Error::UnsupportedTopology("topo_draid")),
        _ => Err(Error::UnsupportedTopology("topo_unknown")),
    }
}

/// Extract the `guid` of each child of a vdev `children` array.
fn nv_child_guids(vtree: &NvList<'_>) -> Result<Vec<u64>> {
    let pair = nv_find(vtree, "children")?;
    let array = pair.get_nv_list_array().map_err(|_| Error::Inconsistent {
        token: "nv_children",
        where_: Location::Vdev { guid: 0 },
    })?;
    let mut out = Vec::new();
    for child in array.iter() {
        let child = child.map_err(|_| Error::Inconsistent {
            token: "nv_child",
            where_: Location::Vdev { guid: 0 },
        })?;
        out.push(nv_u64(&child, "guid")?);
    }
    Ok(out)
}

/// Find the member whose label's top-level `guid` equals `guid`, whichever of
/// its four labels is readable. `None` when no member carries it (a missing
/// device); two members that do are an ambiguous set and an error.
fn find_member_by_guid<R: BlockRead>(
    members: &mut [PoolMember<R>],
    guid: u64,
    sha: &mut Sha256,
) -> Result<Option<usize>> {
    let mut found = None;
    for (i, member) in members.iter_mut().enumerate() {
        let (labels, _) = read_config_labels(member, sha);
        let matches = labels.iter().any(|payload| {
            NvList::from_bytes(payload)
                .is_ok_and(|config| nv_u64(&config, "guid").is_ok_and(|g| g == guid))
        });
        if matches && found.replace(i).is_some() {
            return Err(Error::BadLabel(LabelReason::DuplicateMember));
        }
    }
    Ok(found)
}

/// Select the active uberblock: the highest valid `(txg, timestamp)` with a
/// verifying checksum across all four labels of every member in the topology,
/// as ZFS does. A mirror member that missed the last writes still carries older
/// uberblocks, so reading only one member's labels can pick a stale tree.
fn select_uberblock<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topology: &Topology,
    ashift: u8,
    sha: &mut Sha256,
) -> Result<UberBlock> {
    let shift = ashift.clamp(UBERBLOCK_SHIFT_MIN, UBERBLOCK_SHIFT_MAX);
    let slot = 1usize << shift;
    let count = UBERBLOCK_ARRAY_SIZE / slot;
    let mut buf = vec![0u8; slot];
    let mut best: Option<UberBlock> = None;
    for mi in topology.members() {
        let Some(member) = members.get_mut(mi) else {
            continue;
        };
        for label in label_offsets(member.device_size_bytes) {
            for i in 0..count {
                let byte_off = label + LABEL_UBERBLOCK_OFFSET + (i * slot) as u64;
                if read_exact(&mut member.reader, byte_off, &mut buf, 0, "io_uberblock").is_err() {
                    continue;
                }
                // The label checksum is seeded with the slot's device offset.
                if let Ok(Some(ub)) = UberBlock::from_bytes(&buf, byte_off >> 9, sha) {
                    best = match best {
                        Some(b) if !ub.is_newer_than(&b) => Some(b),
                        _ => Some(ub),
                    };
                }
            }
        }
    }
    best.ok_or(Error::NoValidUberblock)
}

/// Byte offsets of a leaf's four labels: L0 and L1 at the front, L2 and L3 in
/// the last 512 KiB of the device rounded down to a label boundary. Only the
/// front two when the device size is unknown or too small.
fn label_offsets(device_size: u64) -> Vec<u64> {
    let mut out = vec![0, LABEL_SIZE];
    let end = device_size - device_size % LABEL_SIZE;
    if end >= 4 * LABEL_SIZE {
        out.push(end - 2 * LABEL_SIZE);
        out.push(end - LABEL_SIZE);
    }
    out
}

/// Refuse an active read feature this reader doesn't understand. ZFS records
/// each enabled feature that a reader must understand once it's active in the
/// `features_for_read` set; features that only matter to writers live in
/// `features_for_write` and never block a read.
fn refused_read_feature(guid: &str) -> Option<&'static str> {
    if READ_FEATURES_UNDERSTOOD.contains(&guid) {
        return None;
    }
    let short = guid.rsplit(':').next().unwrap_or(guid);
    Some(
        REFUSED_FEATURE_TOKENS
            .iter()
            .find(|t| **t == short)
            .copied()
            .unwrap_or("feat_unknown_read_incompat"),
    )
}

/// The first active read feature this reader refuses, in the order given. A
/// pool using `draid_failure_domains` has `draid` active too, and the label may
/// list `draid` first, so when plain `draid` would be the refusal and the more
/// specific feature is active, that one names it. Any other order stands.
fn check_read_features<'a>(guids: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let refused: Vec<&'static str> = guids.into_iter().filter_map(refused_read_feature).collect();
    match refused.first() {
        None => Ok(()),
        Some(&"draid") if refused.contains(&"draid_failure_domains") => {
            Err(Error::UnsupportedFeature("draid_failure_domains"))
        }
        Some(token) => Err(Error::UnsupportedFeature(token)),
    }
}

/// Read features this reader handles, or doesn't need to:
///
/// - Formats it reads: lz4 and zstd compression, embedded data, hole birth,
///   large blocks (up to 16 MiB), large dnodes and names over 255 bytes
///   (`longname`, held in fat ZAPs like any other name).
/// - Pool bookkeeping it never consults: extensible datasets, vdev ZAPs v2,
///   the head error log, bookmarks and crash dumps.
/// - Checksums: SHA-512 and BLAKE3 are verified. Skein and Edon-R are refused
///   block by block with a typed error, so a pool that uses them elsewhere still
///   opens.
/// - Encryption: Every block of an encrypted dataset is refused with the typed
///   `encryption` error, so an unencrypted `/boot` dataset beside encrypted ones
///   still reads.
const READ_FEATURES_UNDERSTOOD: &[&str] = &[
    "com.datto:encryption",
    "org.illumos:lz4_compress",
    "org.freebsd:zstd_compress",
    "com.delphix:embedded_data",
    "com.delphix:hole_birth",
    "org.open-zfs:large_blocks",
    "org.zfsonlinux:large_dnode",
    "com.delphix:extensible_dataset",
    "com.klarasystems:vdev_zaps_v2",
    "com.delphix:head_errlog",
    "com.delphix:bookmarks",
    "com.datto:bookmark_v2",
    "com.delphix:bookmark_written",
    "com.delphix:redaction_bookmarks",
    "com.joyent:multi_vdev_crash_dump",
    "org.zfsonlinux:longname",
    "org.illumos:sha512",
    "org.illumos:skein",
    "org.illumos:edonr",
    "org.openzfs:blake3",
];

/// Tokens for the refused read features this reader knows by name; any other
/// active read feature is `feat_unknown_read_incompat`.
const REFUSED_FEATURE_TOKENS: &[&str] = &[
    "raidz_expansion",
    "device_removal",
    "draid",
    "dynamic_gang_header",
    "redacted_datasets",
    "redaction_list_spill",
    // OpenZFS 2.5 features, both not read-only compatible.
    "tinyzap",
    "draid_failure_domains",
    // OpenZFS master: AnyRAID vdevs (`anymirror`), tiled over unequal disks.
    "anyraid",
];

/// Check every active feature in the MOS `features_for_read` ZAP (feature guid
/// to reference count; a count of 0 means enabled but unused). A pool older
/// than feature flags (SPA version 28 and below) has no such ZAP.
fn check_mos_features<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topology: &Topology,
    mos: &Dnode,
    objdir: &Dnode,
    order: EndianOrder,
) -> Result<()> {
    let Some(obj) = zap_lookup(members, topology, objdir, "features_for_read", order)? else {
        return Ok(());
    };
    let features = read_object_dnode(members, topology, mos, obj, order)?;
    let active: Vec<String> = zap_entries(members, topology, &features, order)?
        .into_iter()
        .filter(|(_, refcount)| *refcount != 0)
        .map(|(guid, _)| guid)
        .collect();
    check_read_features(active.iter().map(String::as_str))
}

/// The pool's checksum salt: 32 bytes ZFS creates with the pool, which key the
/// salted checksums (BLAKE3, Skein, Edon-R). Older pools may lack it.
fn checksum_salt<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topology: &Topology,
    objdir: &Dnode,
    order: EndianOrder,
) -> Result<Option<[u8; 32]>> {
    let Some(bytes) = zap_lookup_bytes(
        members,
        topology,
        objdir,
        "org.illumos:checksum_salt",
        order,
    )?
    else {
        return Ok(None);
    };
    let salt = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::Inconsistent {
        token: "checksum_salt",
        where_: Location::Mos,
    })?;
    Ok(Some(salt))
}

// --- nvlist helpers (keys are always static literals) --------------------------

fn nv_find<'a>(list: &NvList<'a>, key: &'static str) -> Result<crate::phys::NvPair<'a, 'a>> {
    for pair in list {
        let pair = pair.map_err(|_| Error::Inconsistent {
            token: "nv_decode",
            where_: Location::Vdev { guid: 0 },
        })?;
        if pair.name == key {
            return Ok(pair);
        }
    }
    Err(Error::NotFound { component: key })
}

/// Is `key` present in `list`?
fn nv_has(list: &NvList<'_>, key: &'static str) -> Result<bool> {
    match nv_find(list, key) {
        Ok(_) => Ok(true),
        Err(Error::NotFound { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

fn nv_u64(list: &NvList<'_>, key: &'static str) -> Result<u64> {
    nv_find(list, key)?
        .get_u64()
        .map_err(|_| Error::Inconsistent {
            token: "nv_u64",
            where_: Location::Vdev { guid: 0 },
        })
}

fn nv_str<'a>(list: &NvList<'a>, key: &'static str) -> Result<&'a str> {
    nv_find(list, key)?
        .get_str()
        .map_err(|_| Error::Inconsistent {
            token: "nv_str",
            where_: Location::Vdev { guid: 0 },
        })
}

fn nv_nvlist<'a>(list: &NvList<'a>, key: &'static str) -> Result<NvList<'a>> {
    nv_find(list, key)?
        .get_nv_list()
        .map_err(|_| Error::Inconsistent {
            token: "nv_nvlist",
            where_: Location::Vdev { guid: 0 },
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_features_installers_activate_are_understood() {
        for guid in [
            "org.illumos:lz4_compress",
            "com.delphix:hole_birth",
            "com.delphix:embedded_data",
            "com.klarasystems:vdev_zaps_v2",
            "com.delphix:head_errlog",
            "org.zfsonlinux:large_dnode",
            "com.datto:encryption",
            "org.zfsonlinux:longname",
            "org.openzfs:blake3",
        ] {
            assert_eq!(refused_read_feature(guid), None, "{guid}");
        }
    }

    #[test]
    fn refused_read_features_carry_their_own_token() {
        let token = |guid| refused_read_feature(guid).unwrap();
        assert_eq!(token("org.openzfs:raidz_expansion"), "raidz_expansion");
        assert_eq!(token("com.delphix:device_removal"), "device_removal");
        assert_eq!(token("org.openzfs:draid"), "draid");
        assert_eq!(
            token("org.openzfs:dynamic_gang_header"),
            "dynamic_gang_header"
        );
        assert_eq!(
            token("com.seagate:draid_failure_domains"),
            "draid_failure_domains"
        );
        assert_eq!(token("com.hpe:tinyzap"), "tinyzap");
        assert_eq!(token("com.klarasystems:anyraid"), "anyraid");
        assert_eq!(token("com.example:future"), "feat_unknown_read_incompat");
    }

    fn refusal_of(features: &[&str]) -> Result<()> {
        check_read_features(features.iter().copied())
    }

    #[test]
    fn plain_draid_keeps_the_draid_token() {
        let refused = refusal_of(&["org.openzfs:draid"]);
        assert_eq!(refused, Err(Error::UnsupportedFeature("draid")));
    }

    #[test]
    fn draid_failure_domains_names_the_refusal_in_either_order() {
        let specific = Err(Error::UnsupportedFeature("draid_failure_domains"));
        let draid = "org.openzfs:draid";
        let domains = "com.seagate:draid_failure_domains";
        assert_eq!(refusal_of(&[draid, domains]), specific);
        assert_eq!(refusal_of(&[domains, draid]), specific);
        assert_eq!(refusal_of(&[domains]), specific);
        assert_eq!(refusal_of(&[draid, "com.hpe:tinyzap", domains]), specific);
    }

    #[test]
    fn the_order_of_every_other_refusal_is_unchanged() {
        let draid = "org.openzfs:draid";
        let domains = "com.seagate:draid_failure_domains";
        let tinyzap = "com.hpe:tinyzap";
        let refused = |token| Err(Error::UnsupportedFeature(token));
        assert_eq!(refusal_of(&[tinyzap, draid, domains]), refused("tinyzap"));
        assert_eq!(refusal_of(&[draid, tinyzap]), refused("draid"));
        assert_eq!(
            refusal_of(&[domains, tinyzap]),
            refused("draid_failure_domains")
        );
        assert_eq!(
            refusal_of(&["com.example:future", draid, domains]),
            refused("feat_unknown_read_incompat")
        );
        assert_eq!(refusal_of(&["com.delphix:hole_birth"]), Ok(()));
        assert_eq!(refusal_of(&[]), Ok(()));
    }

    #[test]
    fn labels_sit_at_both_ends_of_the_device() {
        let mib = 1024 * 1024;
        assert_eq!(
            label_offsets(128 * mib),
            [
                0,
                LABEL_SIZE,
                128 * mib - 2 * LABEL_SIZE,
                128 * mib - LABEL_SIZE
            ]
        );
        // The end labels align down to a label boundary.
        let odd = 128 * mib + 1000;
        assert_eq!(label_offsets(odd)[3], 128 * mib - LABEL_SIZE);
        // Unknown or tiny devices: The front two only.
        assert_eq!(label_offsets(0), [0, LABEL_SIZE]);
        assert_eq!(label_offsets(3 * LABEL_SIZE), [0, LABEL_SIZE]);
    }

    /// A minimal XDR nvlist writer, to hand-make `vdev_tree` lists.
    mod xdr {
        use alloc::{vec, vec::Vec};

        pub(super) fn word(out: &mut Vec<u8>, v: u32) {
            out.extend(v.to_be_bytes());
        }

        fn pair(name: &str, data_type: u32, count: u32, value: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            word(&mut body, name.len() as u32);
            body.extend(name.as_bytes());
            body.resize(body.len().next_multiple_of(4), 0);
            word(&mut body, data_type);
            word(&mut body, count);
            body.extend(value);
            let mut out = Vec::new();
            word(&mut out, body.len() as u32 + 8);
            word(&mut out, 64);
            out.extend(body);
            out
        }

        pub(super) fn u64_pair(name: &str, v: u64) -> Vec<u8> {
            pair(name, 8, 1, &v.to_be_bytes())
        }

        pub(super) fn str_pair(name: &str, v: &str) -> Vec<u8> {
            let mut value = Vec::new();
            word(&mut value, v.len() as u32);
            value.extend(v.as_bytes());
            value.resize(value.len().next_multiple_of(4), 0);
            pair(name, 9, 1, &value)
        }

        /// The body of a nested list: version, flags, pairs, end marker.
        pub(super) fn body(pairs: &[Vec<u8>]) -> Vec<u8> {
            let mut out = vec![0, 0, 0, 0, 0, 0, 0, 1];
            for p in pairs {
                out.extend(p);
            }
            out.extend([0u8; 8]);
            out
        }

        pub(super) fn list_array_pair(name: &str, lists: &[Vec<Vec<u8>>]) -> Vec<u8> {
            let value: Vec<u8> = lists.iter().flat_map(|l| body(l)).collect();
            pair(name, 20, lists.len() as u32, &value)
        }

        pub(super) fn top_level(pairs: &[Vec<u8>]) -> Vec<u8> {
            let mut out = vec![1, 1, 0, 0];
            out.extend(body(pairs));
            out
        }
    }

    fn leaf(kind: &str, id: u64) -> Vec<Vec<u8>> {
        vec![
            xdr::str_pair("type", kind),
            xdr::u64_pair("id", id),
            xdr::u64_pair("guid", 1000 + id),
        ]
    }

    fn role_of(pairs: &[Vec<u8>]) -> TopLevelRole {
        let bytes = xdr::top_level(pairs);
        top_level_role(&NvList::from_bytes(&bytes).unwrap())
    }

    fn with(mut pairs: Vec<Vec<u8>>, extra: Vec<u8>) -> Vec<Vec<u8>> {
        pairs.push(extra);
        pairs
    }

    fn logged(kind: &str) -> Vec<Vec<u8>> {
        with(leaf(kind, 1), xdr::u64_pair("is_log", 1))
    }

    #[test]
    fn a_log_disk_or_file_is_a_log_vdev() {
        assert_eq!(role_of(&logged("file")), TopLevelRole::Log);
        assert_eq!(role_of(&logged("disk")), TopLevelRole::Log);
    }

    #[test]
    fn a_log_vdev_that_is_a_mirror_of_disks_or_files_is_a_log_vdev() {
        let mirror = with(
            logged("mirror"),
            xdr::list_array_pair("children", &[leaf("file", 0), leaf("disk", 1)]),
        );
        assert_eq!(role_of(&mirror), TopLevelRole::Log);
    }

    #[test]
    fn a_log_mirror_with_no_children_or_a_child_that_is_not_a_plain_device_is_not_clear() {
        assert_eq!(role_of(&logged("mirror")), TopLevelRole::Other);
        let empty = with(logged("mirror"), xdr::list_array_pair("children", &[]));
        assert_eq!(role_of(&empty), TopLevelRole::Other);
        let nested = with(
            logged("mirror"),
            xdr::list_array_pair("children", &[leaf("file", 0), leaf("raidz", 1)]),
        );
        assert_eq!(role_of(&nested), TopLevelRole::Other);
    }

    #[test]
    fn a_data_vdev_is_not_a_log_vdev() {
        assert_eq!(role_of(&leaf("file", 0)), TopLevelRole::Data);
        let marked = with(leaf("disk", 0), xdr::u64_pair("is_log", 0));
        assert_eq!(role_of(&marked), TopLevelRole::Data);
    }

    #[test]
    fn a_special_or_dedup_vdev_reads_like_a_data_vdev_and_is_never_a_log() {
        // The real labels carry no class key in the nvlist, only `is_log: 0`.
        let class = with(leaf("mirror", 1), xdr::u64_pair("is_log", 0));
        assert_eq!(role_of(&class), TopLevelRole::Data);
        let tagged = with(class, xdr::str_pair("alloc_bias", "special"));
        assert_eq!(role_of(&tagged), TopLevelRole::Other);
    }

    #[test]
    fn a_log_vdev_that_is_removed_indirect_or_marked_is_not_clear() {
        for key in NON_LOG_VDEV_KEYS {
            let marked = with(logged("file"), xdr::u64_pair(key, 1));
            assert_eq!(role_of(&marked), TopLevelRole::Other, "{key}");
        }
        for kind in ["hole", "indirect", "missing", "raidz", "draid", "replacing"] {
            assert_eq!(role_of(&logged(kind)), TopLevelRole::Other, "{kind}");
        }
    }

    #[test]
    fn an_unknown_is_log_value_or_a_missing_type_is_not_clear() {
        for value in [2, 3, u64::MAX] {
            let odd = with(leaf("file", 1), xdr::u64_pair("is_log", value));
            assert_eq!(role_of(&odd), TopLevelRole::Other, "{value}");
        }
        let text = with(leaf("file", 1), xdr::str_pair("is_log", "1"));
        assert_eq!(role_of(&text), TopLevelRole::Other);
        let untyped = vec![xdr::u64_pair("id", 1), xdr::u64_pair("is_log", 1)];
        assert_eq!(role_of(&untyped), TopLevelRole::Other);
    }

    /// The label tests damage the committed fixtures, whose metadata is
    /// LZ4-compressed.
    #[cfg(feature = "lz4")]
    mod fixture_labels {
        use super::*;
        use crate::synthetic_pool::Image;

        fn fixture_member(name: &str) -> PoolMember<Image> {
            use std::io::Read as _;
            let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
            let raw = std::fs::read(path).unwrap();
            let mut decoder = ruzstd::decoding::StreamingDecoder::new(raw.as_slice()).unwrap();
            let mut image = Vec::new();
            decoder.read_to_end(&mut image).unwrap();
            let device_size_bytes = image.len() as u64;
            PoolMember {
                reader: Image(image),
                device_size_bytes,
            }
        }

        fn label_nvpairs_at(member: &PoolMember<Image>, label: usize) -> usize {
            label_offsets(member.device_size_bytes)[label] as usize + L0_NVPAIRS_BYTE as usize
        }

        fn wipe_label(member: &mut PoolMember<Image>, label: usize) {
            let at = label_nvpairs_at(member, label);
            member.reader.0[at..at + LabelNvPairs::SIZE].fill(0);
        }

        /// Rewrite the config of one label with `edit` and checksum it again.
        fn edit_label(member: &mut PoolMember<Image>, label: usize, edit: impl FnOnce(&mut [u8])) {
            let at = label_nvpairs_at(member, label);
            let region = &mut member.reader.0[at..at + LabelNvPairs::SIZE];
            let mut payload = region[..LabelNvPairs::SIZE - 40].to_vec();
            edit(&mut payload);
            let mut sha = Sha256::new(Sha256Implementation::Generic).unwrap();
            LabelNvPairs { payload: &payload }
                .to_bytes(region, (at >> 9) as u64, &mut sha, EndianOrder::Big)
                .unwrap();
        }

        /// Overwrite the `u64` that follows the name `key` in an XDR nvlist.
        fn set_u64(payload: &mut [u8], key: &str, value: u64) {
            let mut needle = (key.len() as u32).to_be_bytes().to_vec();
            needle.extend(key.as_bytes());
            needle.resize(needle.len().next_multiple_of(4), 0);
            needle.extend(8u32.to_be_bytes()); // data type: uint64
            needle.extend(1u32.to_be_bytes()); // one element
            let at = payload
                .windows(needle.len())
                .position(|w| w == needle.as_slice())
                .unwrap()
                + needle.len();
            payload[at..at + 8].copy_from_slice(&value.to_be_bytes());
        }

        fn import_name(members: Vec<PoolMember<Image>>) -> Result<String> {
            let mut members = members;
            import(&mut members).map(|pool| pool.pool_name)
        }

        fn u64_hits(payload: &[u8], key: &str) -> Vec<usize> {
            let mut needle = (key.len() as u32).to_be_bytes().to_vec();
            needle.extend(key.as_bytes());
            needle.resize(needle.len().next_multiple_of(4), 0);
            needle.extend(8u32.to_be_bytes());
            needle.extend(1u32.to_be_bytes());
            let hits: Vec<usize> = payload
                .windows(needle.len())
                .enumerate()
                .filter(|(_, w)| *w == needle.as_slice())
                .map(|(at, _)| at + needle.len())
                .collect();
            assert!(!hits.is_empty(), "{key}");
            hits
        }

        /// Overwrite every `u64` that follows the name `key`.
        fn set_u64_everywhere(payload: &mut [u8], key: &str, value: u64) {
            for at in u64_hits(payload, key) {
                payload[at..at + 8].copy_from_slice(&value.to_be_bytes());
            }
        }

        /// Overwrite the first one: the label's own, ahead of the copy inside
        /// `vdev_tree`.
        fn set_first_u64(payload: &mut [u8], key: &str, value: u64) {
            let at = u64_hits(payload, key)[0];
            payload[at..at + 8].copy_from_slice(&value.to_be_bytes());
        }

        /// A single-disk pool the kernel wrote, relabeled as the data vdev of a
        /// pool with `children` top-level vdevs.
        fn data_member_of(children: u64) -> (PoolMember<Image>, u64) {
            let mut data = fixture_member("single_lz4.0.img.zst");
            let (guid, _) = peek_pool_id(&mut data).unwrap();
            for label in 0..4 {
                edit_label(&mut data, label, |p| {
                    set_u64_everywhere(p, "vdev_children", children);
                });
            }
            (data, guid)
        }

        /// The log disk of a pool the kernel wrote (`real_roles_log`), joined to
        /// the data pool above by its pool GUID and given the top-level `id`.
        fn log_member_of(
            pool_guid: u64,
            id: u64,
            edit: impl Fn(&mut [u8]) + Copy,
        ) -> PoolMember<Image> {
            let mut log = fixture_member("real_log_member.0.img.zst");
            for label in 0..4 {
                edit_label(&mut log, label, |p| {
                    set_u64_everywhere(p, "pool_guid", pool_guid);
                    set_u64_everywhere(p, "id", id);
                    set_u64_everywhere(p, "vdev_children", 2);
                    edit(p);
                });
            }
            log
        }

        fn refused(members: Vec<PoolMember<Image>>) -> bool {
            matches!(
                import_name(members),
                Err(Error::UnsupportedTopology("topo_multi_toplevel"))
            )
        }

        #[test]
        fn a_pool_with_a_log_vdev_beside_its_data_vdev_reads_from_the_data_vdev() {
            let (data, guid) = data_member_of(2);
            let log = log_member_of(guid, 1, |_| {});
            assert_eq!(import_name(vec![data, log]).unwrap(), "lamzt_single_lz4");
        }

        #[test]
        fn the_member_order_does_not_change_the_log_vdev_import() {
            let (data, guid) = data_member_of(2);
            let log = log_member_of(guid, 1, |_| {});
            assert_eq!(import_name(vec![log, data]).unwrap(), "lamzt_single_lz4");
        }

        #[test]
        fn a_log_vdev_label_alone_cannot_open_the_pool() {
            let (_, guid) = data_member_of(2);
            let log = log_member_of(guid, 1, |_| {});
            assert!(import_name(vec![log]).is_err());
        }

        #[test]
        fn a_pool_with_a_log_vdev_whose_member_is_absent_is_refused() {
            let (data, _) = data_member_of(2);
            assert!(refused(vec![data]));
        }

        #[test]
        fn a_second_vdev_that_is_not_a_log_is_refused() {
            let (data, guid) = data_member_of(2);
            let second = log_member_of(guid, 1, |p| {
                set_u64_everywhere(p, "is_log", 0);
            });
            assert!(refused(vec![data, second]));
        }

        #[test]
        fn a_label_whose_two_is_log_values_disagree_is_not_a_log() {
            let (data, guid) = data_member_of(2);
            let log = log_member_of(guid, 1, |p| set_first_u64(p, "is_log", 0));
            assert!(refused(vec![data, log]));
        }

        #[test]
        fn a_log_vdev_of_another_pool_does_not_count() {
            let (data, guid) = data_member_of(2);
            let stranger = log_member_of(guid ^ 1, 1, |_| {});
            assert!(refused(vec![data, stranger]));
        }

        #[test]
        fn an_extra_vdev_that_is_not_present_is_refused_even_beside_a_log_vdev() {
            let (data, guid) = data_member_of(3);
            let log = log_member_of(guid, 1, |p| {
                set_u64_everywhere(p, "vdev_children", 3);
            });
            assert!(refused(vec![data, log]));
        }

        #[test]
        fn two_log_vdevs_beside_the_data_vdev_read_from_the_data_vdev() {
            let (data, guid) = data_member_of(3);
            let first = log_member_of(guid, 1, |p| set_u64_everywhere(p, "vdev_children", 3));
            let second = log_member_of(guid, 2, |p| {
                set_u64_everywhere(p, "vdev_children", 3);
                set_u64_everywhere(p, "guid", 77);
            });
            assert_eq!(
                import_name(vec![first, second, data]).unwrap(),
                "lamzt_single_lz4"
            );
        }

        #[test]
        fn a_log_vdev_claiming_the_data_vdevs_id_is_refused() {
            let (data, guid) = data_member_of(2);
            let log = log_member_of(guid, 0, |_| {});
            assert!(refused(vec![data, log]));
        }

        #[test]
        fn a_damaged_first_label_does_not_stop_the_import() {
            let mut member = fixture_member("single_lz4.0.img.zst");
            wipe_label(&mut member, 0);
            assert_eq!(import_name(vec![member]).unwrap(), "lamzt_single_lz4");
        }

        #[test]
        fn the_labels_at_the_end_of_the_device_are_read_when_the_front_ones_are_gone() {
            let mut member = fixture_member("single_lz4.0.img.zst");
            wipe_label(&mut member, 0);
            wipe_label(&mut member, 1);
            assert_eq!(import_name(vec![member]).unwrap(), "lamzt_single_lz4");
        }

        #[test]
        fn a_device_with_no_readable_label_is_a_label_error() {
            let mut member = fixture_member("single_lz4.0.img.zst");
            for label in 0..4 {
                wipe_label(&mut member, label);
            }
            assert!(matches!(import_name(vec![member]), Err(Error::BadLabel(_))));
        }

        fn wipe_every_label(member: &mut PoolMember<Image>) {
            for label in 0..4 {
                wipe_label(member, label);
            }
        }

        fn imported_members(members: Vec<PoolMember<Image>>) -> Result<Vec<usize>> {
            let mut members = members;
            import(&mut members).map(|pool| pool.topology.members())
        }

        #[test]
        fn a_mirror_imports_from_the_member_that_is_present() {
            let present = |name| imported_members(vec![fixture_member(name)]);
            assert_eq!(present("mirror_lz4.0.img.zst"), Ok(vec![0]));
            assert_eq!(present("mirror_lz4.1.img.zst"), Ok(vec![0]));
        }

        #[test]
        fn a_mirror_member_with_no_readable_label_is_treated_as_missing() {
            let mut dead = fixture_member("mirror_lz4.0.img.zst");
            wipe_every_label(&mut dead);
            let alive = fixture_member("mirror_lz4.1.img.zst");
            assert_eq!(imported_members(vec![dead, alive]), Ok(vec![1]));
        }

        #[test]
        fn a_mirror_with_no_listed_device_present_says_so() {
            let mut stranger = fixture_member("mirror_lz4.0.img.zst");
            for label in 0..4 {
                edit_label(&mut stranger, label, |p| set_u64(p, "guid", 7));
            }
            assert_eq!(
                imported_members(vec![stranger]),
                Err(Error::BadLabel(LabelReason::MemberMissing))
            );
        }

        #[test]
        fn a_single_disk_pool_needs_its_own_device() {
            let mut stranger = fixture_member("single_lz4.0.img.zst");
            for label in 0..4 {
                edit_label(&mut stranger, label, |p| set_u64(p, "guid", 7));
            }
            assert_eq!(
                imported_members(vec![stranger]),
                Err(Error::BadLabel(LabelReason::MemberMissing))
            );
        }

        #[test]
        fn a_cloned_mirror_member_makes_the_set_ambiguous() {
            let members = vec![
                fixture_member("mirror_lz4.0.img.zst"),
                fixture_member("mirror_lz4.0.img.zst"),
                fixture_member("mirror_lz4.1.img.zst"),
            ];
            assert_eq!(
                imported_members(members),
                Err(Error::BadLabel(LabelReason::DuplicateMember))
            );
        }

        #[test]
        fn a_cloned_single_disk_makes_the_set_ambiguous() {
            let members = vec![
                fixture_member("single_lz4.0.img.zst"),
                fixture_member("single_lz4.0.img.zst"),
            ];
            assert_eq!(
                imported_members(members),
                Err(Error::BadLabel(LabelReason::DuplicateMember))
            );
        }

        #[test]
        fn a_cloned_raidz_column_makes_the_set_ambiguous() {
            let members = vec![
                fixture_member("raidz1_lz4.0.img.zst"),
                fixture_member("raidz1_lz4.0.img.zst"),
                fixture_member("raidz1_lz4.1.img.zst"),
            ];
            assert_eq!(
                imported_members(members),
                Err(Error::BadLabel(LabelReason::DuplicateMember))
            );
        }

        #[test]
        fn mirror_members_are_found_by_any_of_their_labels() {
            let mut members = vec![
                fixture_member("mirror_lz4.0.img.zst"),
                fixture_member("mirror_lz4.1.img.zst"),
            ];
            for member in &mut members {
                wipe_label(member, 0);
            }
            assert!(import_name(members).is_ok());
        }

        #[test]
        fn the_newest_label_decides_the_pool_config() {
            let rename = |payload: &mut [u8]| {
                let at = payload
                    .windows(16)
                    .position(|w| w == b"lamzt_single_lz4")
                    .unwrap();
                payload[at + 15] = b'X';
            };
            let txg_of = |payload: &[u8]| {
                let config = NvList::from_bytes(payload).unwrap();
                nv_u64(&config, "txg").unwrap()
            };
            let mut member = fixture_member("single_lz4.0.img.zst");
            let txg = {
                let at = label_nvpairs_at(&member, 0);
                txg_of(&member.reader.0[at..at + LabelNvPairs::SIZE - 40])
            };
            // An older renamed label loses to the three current ones.
            edit_label(&mut member, 0, |p| {
                rename(p);
                set_u64(p, "txg", txg - 1);
            });
            assert_eq!(import_name(vec![member]).unwrap(), "lamzt_single_lz4");
            // A newer one wins.
            let mut member = fixture_member("single_lz4.0.img.zst");
            edit_label(&mut member, 0, |p| {
                rename(p);
                set_u64(p, "txg", txg + 1);
            });
            assert_eq!(import_name(vec![member]).unwrap(), "lamzt_single_lzX");
        }

        #[test]
        fn a_destroyed_pool_is_not_imported_but_an_exported_one_is() {
            let relabel = |state: u64| {
                let mut member = fixture_member("single_lz4.0.img.zst");
                for label in 0..4 {
                    edit_label(&mut member, label, |p| set_u64(p, "state", state));
                }
                member
            };
            assert!(matches!(
                import_name(vec![relabel(POOL_STATE_DESTROYED)]),
                Err(Error::Unsupported("pool_destroyed"))
            ));
            assert!(matches!(
                peek_pool_id(&mut relabel(POOL_STATE_DESTROYED)),
                Err(Error::Unsupported("pool_destroyed"))
            ));
            assert_eq!(import_name(vec![relabel(1)]).unwrap(), "lamzt_single_lz4");
            assert_eq!(peek_pool_id(&mut relabel(0)).unwrap().1, "lamzt_single_lz4");
        }

        #[test]
        fn one_label_marked_destroyed_at_the_newest_txg_refuses_the_pool() {
            let mut member = fixture_member("single_lz4.0.img.zst");
            edit_label(&mut member, 1, |p| {
                set_u64(p, "state", POOL_STATE_DESTROYED);
            });
            assert!(matches!(
                import_name(vec![member]),
                Err(Error::Unsupported("pool_destroyed"))
            ));
        }
    }
}
