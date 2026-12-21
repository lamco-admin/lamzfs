// SPDX-License-Identifier: MIT OR Apache-2.0
//! Object-set and ZAP navigation built on the dnode read primitive
//! ([`crate::file`]): decode an object set, read an object's dnode out of the
//! dnode array, and look up names in a (micro) ZAP. These are the steps the MOS
//! and DSL walks compose.

use alloc::{string::String, vec, vec::Vec};

use crate::{
    block_read::{BlockRead, PoolMember},
    error::{Error, Location, Result},
    file::{read_dnode_block, read_dnode_range, with_decoder},
    phys::{
        BlockPointer, Dnode, EndianOrder, ObjectSet, ZapLeafChunkData, ZapLeafChunkEntry,
        ZapLeafHeader, ZapMicroIterator,
    },
    vdev::{read_block_pointer, Topology},
};

/// ZAP block types (first `u64` of a block).
const ZAP_MICRO: u64 = 0x8000_0000_0000_0003;
const ZAP_FAT_HEADER: u64 = 0x8000_0000_0000_0001;
/// Fat-ZAP leaf layout: a 48-byte header, then a `1 << (block_shift - 5)`-entry
/// `u16` hash table, then 24-byte chunks.
const ZAP_LEAF_HEADER_SIZE: usize = 48;
const ZAP_LEAF_CHUNK_SIZE: usize = 24;
/// Upper bound on leaf blocks scanned in one fat ZAP (denial-of-boot guard).
const MAX_ZAP_LEAF_BLOCKS: u64 = 1 << 20;

/// On-disk dnode slot size; object `n`'s dnode starts at byte `n * 512` of the
/// dnode array (the object set's meta-dnode data). A large dnode
/// (`dnodesize=auto` and up) fills `dn_extra_slots` more slots after its own.
const DNODE_SIZE: u64 = 512;
/// `DNODE_MAX_SIZE` is 16 KiB: at most 32 slots.
const DNODE_MAX_SLOTS: u64 = 32;
/// The dnode header before the block pointers (`DNODE_CORE_SIZE`).
const DNODE_HEADER_SIZE: usize = 64;
const BLKPTR_SIZE: usize = 128;
/// Header byte offsets (`dnode_phys_t`).
const DN_NBLKPTR: usize = 3;
const DN_FLAGS: usize = 7;
const DN_BONUSLEN: usize = 10;
const DN_EXTRA_SLOTS: usize = 12;
/// `DNODE_FLAG_SPILL_BLKPTR`: a spill block pointer fills the dnode's last
/// 128 bytes.
const DNODE_FLAG_SPILL_BLKPTR: u8 = 1 << 2;

/// An object's dnode and its whole bonus buffer. For a large dnode the bonus
/// runs past the first 512-byte slot, so [`Dnode::bonus_used`] doesn't hold it;
/// read the bonus from here.
pub(crate) struct ObjectDnode {
    pub dnode: Dnode,
    pub bonus: Vec<u8>,
    /// The raw 128-byte spill block pointer when the dnode carries one. It's
    /// decoded only by the system-attribute reader, so a bad pointer on an
    /// object nobody asks about can't fail an unrelated walk.
    pub spill: Option<Vec<u8>>,
}

/// Read and decode the object set rooted at `bp` (the value is owned — the meta
/// dnode's pointers/bonus are copied out of the decode buffer).
pub(crate) fn read_objset<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    bp: &BlockPointer,
    order: EndianOrder,
) -> Result<ObjectSet> {
    let bytes = read_block_pointer(members, topo, bp)?;
    with_decoder(&bytes, order, ObjectSet::from_decoder).map_err(|_| Error::Inconsistent {
        token: "objset_decode",
        where_: Location::Mos,
    })
}

/// Read object `objnum`'s dnode out of `dnode_array` (an object set's
/// meta-dnode), for its block pointers. Use [`read_object`] for its bonus.
pub(crate) fn read_object_dnode<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    dnode_array: &Dnode,
    objnum: u64,
    order: EndianOrder,
) -> Result<Dnode> {
    Ok(read_object(members, topo, dnode_array, objnum, order)?.dnode)
}

/// Read object `objnum`'s dnode and whole bonus buffer out of `dnode_array`.
pub(crate) fn read_object<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    dnode_array: &Dnode,
    objnum: u64,
    order: EndianOrder,
) -> Result<ObjectDnode> {
    let inconsistent = |token| Error::Inconsistent {
        token,
        where_: Location::Dnode { obj: objnum },
    };
    // `objnum` can be a raw ZAP value (a DSL object number), so guard the
    // byte-offset multiply against wrap on a hostile value.
    let byte_off = objnum
        .checked_mul(DNODE_SIZE)
        .ok_or_else(|| inconsistent("dnode_obj_overflow"))?;
    let first = read_dnode_range(
        members,
        topo,
        dnode_array,
        byte_off,
        DNODE_SIZE as usize,
        order,
    )?;
    let extra_slots = u64::from(first[DN_EXTRA_SLOTS]);
    if extra_slots == 0 {
        let spill = spill_bytes(&first);
        let dnode = decode_dnode(&first, objnum, order)?;
        let bonus = dnode.bonus_used().to_vec();
        return Ok(ObjectDnode {
            dnode,
            bonus,
            spill,
        });
    }

    // A large dnode never crosses its dnode block.
    let slots = extra_slots + 1;
    let block_slots = (u64::from(dnode_array.data_block_size_sectors) << 9) / DNODE_SIZE;
    if slots > DNODE_MAX_SLOTS || block_slots == 0 || objnum % block_slots + slots > block_slots {
        return Err(inconsistent("dnode_slots"));
    }
    let size = (slots * DNODE_SIZE) as usize;
    let full = read_dnode_range(members, topo, dnode_array, byte_off, size, order)?;

    let nblkptr = usize::from(full[DN_NBLKPTR]);
    let spill = full[DN_FLAGS] & DNODE_FLAG_SPILL_BLKPTR != 0;
    let len_bytes = [full[DN_BONUSLEN], full[DN_BONUSLEN + 1]];
    let bonus_len = usize::from(match order {
        EndianOrder::Big => u16::from_be_bytes(len_bytes),
        EndianOrder::Little => u16::from_le_bytes(len_bytes),
    });
    let bonus_start = DNODE_HEADER_SIZE + nblkptr * BLKPTR_SIZE;
    let bonus_room = size - if spill { BLKPTR_SIZE } else { 0 };
    if bonus_start > DNODE_SIZE as usize || bonus_start + bonus_len > bonus_room {
        return Err(inconsistent("dnode_bonus_len"));
    }

    // The header and block pointers sit where a 512-byte dnode has them, so
    // the 512-byte decoder reads them once the bonus length and spill flag
    // (whose pointer isn't in this slot) are cleared.
    let mut slot0 = vec![0u8; DNODE_SIZE as usize];
    slot0[..bonus_start].copy_from_slice(&full[..bonus_start]);
    slot0[DN_FLAGS] &= !DNODE_FLAG_SPILL_BLKPTR;
    slot0[DN_BONUSLEN] = 0;
    slot0[DN_BONUSLEN + 1] = 0;
    let dnode = decode_dnode(&slot0, objnum, order)?;
    let bonus = full[bonus_start..bonus_start + bonus_len].to_vec();
    Ok(ObjectDnode {
        dnode,
        bonus,
        spill: spill_bytes(&full),
    })
}

/// The spill block pointer: the last 128 bytes of the dnode (of all its slots
/// for a large dnode), present when `DNODE_FLAG_SPILL_BLKPTR` is set.
fn spill_bytes(dnode_bytes: &[u8]) -> Option<Vec<u8>> {
    if dnode_bytes.get(DN_FLAGS)? & DNODE_FLAG_SPILL_BLKPTR == 0 {
        return None;
    }
    let start = dnode_bytes.len().checked_sub(BLKPTR_SIZE)?;
    dnode_bytes.get(start..).map(<[u8]>::to_vec)
}

/// Decode one 512-byte dnode slot.
fn decode_dnode(buf: &[u8], objnum: u64, order: EndianOrder) -> Result<Dnode> {
    with_decoder(buf, order, Dnode::from_decoder)
        .map_err(|_| Error::Inconsistent {
            token: "dnode_decode",
            where_: Location::Dnode { obj: objnum },
        })?
        .ok_or(Error::Inconsistent {
            token: "dnode_empty",
            where_: Location::Dnode { obj: objnum },
        })
}

/// Decode every entry of a micro-ZAP object into owned `(name, value)` pairs.
/// (Fat ZAPs — only for very large directories — are not yet handled; the boot
/// ZAPs this reader targets, the object directory / master node / small dirs,
/// are micro.)
pub(crate) fn zap_entries<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    order: EndianOrder,
) -> Result<Vec<(String, u64)>> {
    let dbsz = (zap_dnode.data_block_size_sectors as usize) << 9;
    if dbsz == 0 {
        return Err(Error::Inconsistent {
            token: "zap_dbsz0",
            where_: Location::Zap { obj: 0 },
        });
    }
    // Read block 0 and dispatch on the ZAP block type.
    let block0 =
        read_dnode_block(members, topo, zap_dnode, 0, order)?.ok_or(Error::Inconsistent {
            token: "zap_empty",
            where_: Location::Zap { obj: 0 },
        })?;
    let bt = block_type(&block0, order).ok_or(Error::Inconsistent {
        token: "zap_short",
        where_: Location::Zap { obj: 0 },
    })?;
    if bt == ZAP_MICRO {
        micro_entries(&block0, order)
    } else if bt == ZAP_FAT_HEADER {
        fat_entries(members, topo, zap_dnode, dbsz, order)
    } else {
        Err(Error::Inconsistent {
            token: "zap_bad_type",
            where_: Location::Zap { obj: 0 },
        })
    }
}

/// First `u64` of a block, in the pool byte order; `None` for a block too
/// short to hold one (an embedded block pointer can declare 4 bytes).
fn block_type(block: &[u8], order: EndianOrder) -> Option<u64> {
    let b = *block.first_chunk::<8>()?;
    Some(match order {
        EndianOrder::Big => u64::from_be_bytes(b),
        EndianOrder::Little => u64::from_le_bytes(b),
    })
}

/// Decode every entry of a single micro-ZAP block.
fn micro_entries(block: &[u8], order: EndianOrder) -> Result<Vec<(String, u64)>> {
    with_decoder(block, order, |dec| {
        let it = ZapMicroIterator::from_decoder(dec).map_err(|_| Error::Inconsistent {
            token: "zap_micro",
            where_: Location::Zap { obj: 0 },
        })?;
        let mut out = Vec::new();
        for entry in it {
            let entry = entry.map_err(|_| Error::Inconsistent {
                token: "zap_entry",
                where_: Location::Zap { obj: 0 },
            })?;
            out.push((String::from(entry.name), entry.value));
        }
        Ok(out)
    })
}

/// Decode every entry of a fat ZAP by scanning its leaf blocks (block 0 is the
/// header / pointer table; entries live in the leaf blocks that follow). Scanning
/// every leaf avoids needing the name-hash + pointer-table lookup for a full
/// listing.
fn fat_entries<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    dbsz: usize,
    order: EndianOrder,
) -> Result<Vec<(String, u64)>> {
    Ok(fat_entries_raw(members, topo, zap_dnode, dbsz, order)?
        .into_iter()
        .map(|(name, value)| (name, value_as_u64(&value)))
        .collect())
}

/// A ZAP integer value, right-aligned into a `u64`. ZAP integer arrays are
/// stored big-endian; a directory entry or object number is one 8-byte value.
fn value_as_u64(value: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    let n = value.len().min(8);
    v[8 - n..].copy_from_slice(&value[value.len() - n..]);
    u64::from_be_bytes(v)
}

/// Every entry of a fat ZAP with its value's raw bytes (`value_int_size *
/// value_length` of them, big-endian integers).
fn fat_entries_raw<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    dbsz: usize,
    order: EndianOrder,
) -> Result<Vec<(String, Vec<u8>)>> {
    let block_shift = dbsz.trailing_zeros();
    let hash_entries = 1usize << (block_shift - 5);
    let chunk_base = ZAP_LEAF_HEADER_SIZE + hash_entries * 2;
    if chunk_base >= dbsz {
        return Err(Error::Inconsistent {
            token: "zap_leaf_geom",
            where_: Location::Zap { obj: 0 },
        });
    }
    let nchunks = (dbsz - chunk_base) / ZAP_LEAF_CHUNK_SIZE;

    let mut out = Vec::new();
    let mut blkid = 1u64;
    while blkid < MAX_ZAP_LEAF_BLOCKS {
        let Some(block) = read_dnode_block(members, topo, zap_dnode, blkid, order)? else {
            break;
        };
        if block_type(&block, order) == Some(ZapLeafHeader::BLOCK_TYPE) {
            collect_leaf(&block, chunk_base, nchunks, order, &mut out)?;
        }
        blkid += 1;
    }
    Ok(out)
}

/// Reassemble every entry of one fat-ZAP leaf block into `out`.
fn collect_leaf(
    block: &[u8],
    chunk_base: usize,
    nchunks: usize,
    order: EndianOrder,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    let bad = || Error::Inconsistent {
        token: "zap_leaf_chunk",
        where_: Location::Zap { obj: 0 },
    };
    for ci in 0..nchunks {
        let off = chunk_base + ci * ZAP_LEAF_CHUNK_SIZE;
        let chunk = block.get(off..off + ZAP_LEAF_CHUNK_SIZE).ok_or_else(bad)?;
        if chunk[0] != ZapLeafChunkEntry::CHUNK_TYPE {
            continue;
        }
        let entry =
            with_decoder(chunk, order, ZapLeafChunkEntry::from_decoder).map_err(|_| bad())?;
        let name_bytes = collect_chunks(
            block,
            chunk_base,
            nchunks,
            entry.name_chunk,
            entry.name_length as usize,
            order,
        )?;
        let name_end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let name = alloc::string::String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();

        let value_len = entry.value_int_size as usize * entry.value_length as usize;
        let value_bytes = collect_chunks(
            block,
            chunk_base,
            nchunks,
            entry.value_chunk,
            value_len,
            order,
        )?;
        out.push((name, value_bytes));
    }
    Ok(())
}

/// Follow a fat-ZAP array-chunk chain from `start`, collecting `length` bytes.
fn collect_chunks(
    block: &[u8],
    chunk_base: usize,
    nchunks: usize,
    start: u16,
    length: usize,
    order: EndianOrder,
) -> Result<Vec<u8>> {
    let bad = || Error::Inconsistent {
        token: "zap_array_chunk",
        where_: Location::Zap { obj: 0 },
    };
    // `length` is attacker-influenced (value_int_size * value_length); the chunk
    // chain can yield at most `nchunks * data_per_chunk` bytes, so reserve the
    // smaller of the two rather than trust a declared multi-MiB length.
    let cap = length.min(nchunks.saturating_mul(ZapLeafChunkData::ZAP_LEAF_DATA_SIZE));
    let mut out = Vec::with_capacity(cap);
    let mut next = Some(start);
    let mut guard = 0usize;
    while out.len() < length {
        let Some(idx) = next else { break };
        let idx = idx as usize;
        if idx >= nchunks || guard > nchunks {
            return Err(bad());
        }
        guard += 1;
        let off = chunk_base + idx * ZAP_LEAF_CHUNK_SIZE;
        let chunk = block.get(off..off + ZAP_LEAF_CHUNK_SIZE).ok_or_else(bad)?;
        let data = with_decoder(chunk, order, ZapLeafChunkData::from_decoder).map_err(|_| bad())?;
        let take = (length - out.len()).min(ZapLeafChunkData::ZAP_LEAF_DATA_SIZE);
        out.extend_from_slice(&data.data[..take]);
        next = data.next;
    }
    Ok(out)
}

/// Look up one name in a ZAP and return its value's raw bytes: a micro-ZAP value
/// as its 8 big-endian bytes, a fat-ZAP value as stored (an array of
/// big-endian integers, such as the 32 one-byte integers of the pool's
/// checksum salt).
pub(crate) fn zap_lookup_bytes<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    name: &str,
    order: EndianOrder,
) -> Result<Option<Vec<u8>>> {
    let dbsz = (zap_dnode.data_block_size_sectors as usize) << 9;
    let block0 =
        read_dnode_block(members, topo, zap_dnode, 0, order)?.ok_or(Error::Inconsistent {
            token: "zap_empty",
            where_: Location::Zap { obj: 0 },
        })?;
    if dbsz != 0 && block_type(&block0, order) == Some(ZAP_FAT_HEADER) {
        return Ok(fat_entries_raw(members, topo, zap_dnode, dbsz, order)?
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v));
    }
    Ok(zap_lookup(members, topo, zap_dnode, name, order)?.map(|v| v.to_be_bytes().to_vec()))
}

/// Look up one name in a micro-ZAP, returning its `u64` value (an object number).
pub(crate) fn zap_lookup<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    name: &str,
    order: EndianOrder,
) -> Result<Option<u64>> {
    Ok(zap_entries(members, topo, zap_dnode, order)?
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synthetic_pool::{dnode, SyntheticPool};

    const LITTLE: EndianOrder = EndianOrder::Little;

    /// A ZAP object whose only block is an embedded pointer declaring `len`
    /// bytes.
    fn zap_with_embedded_block(
        len: usize,
    ) -> (
        Vec<PoolMember<crate::synthetic_pool::Image>>,
        Topology,
        Dnode,
    ) {
        let pointer = SyntheticPool::embedded_pointer(&vec![0u8; len], 13, len);
        let (members, topo) = SyntheticPool::new().single_vdev();
        (members, topo, dnode(13, &[pointer], 1, 14, 1, 0))
    }

    #[test]
    fn zap_block_shorter_than_a_block_type_is_an_error() {
        for len in [1, 4, 7] {
            let (mut members, topo, zap) = zap_with_embedded_block(len);
            assert!(
                zap_entries(&mut members, &topo, &zap, LITTLE).is_err(),
                "{len} bytes"
            );
            assert!(
                zap_lookup_bytes(&mut members, &topo, &zap, "x", LITTLE).is_err(),
                "{len} bytes"
            );
        }
    }
}
