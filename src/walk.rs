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
        ZapLeafHeader, ZapMicroEntry, ZapMicroHeader,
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
/// Upper bound on block IDs scanned in one fat ZAP (denial-of-boot guard). Every
/// probe of a hole re-reads an indirect block, so this bounds the time as well
/// as the memory; 65,536 leaves hold well over the entry cap below.
const MAX_ZAP_LEAF_BLOCKS: u64 = 1 << 16;
/// Upper bound on the entries one fat ZAP may list. Leaf blocks can alias (one
/// block pointed to from many IDs), so the block cap alone doesn't bound this.
const MAX_ZAP_ENTRIES: usize = 1 << 18;
/// Longest entry name: 1023 bytes (`longname`) and the terminating NUL.
const MAX_ZAP_NAME_BYTES: usize = 1024;
/// Longest entry value, in bytes (`value_int_size * value_length`). The
/// largest one this reader looks up is the 32-byte checksum salt.
const MAX_ZAP_VALUE_BYTES: usize = 64 * 1024;
/// Upper bound on the declared name and value bytes of all entries listed from
/// one fat ZAP. A leaf can make every entry claim the same long chunk chain, so
/// a single 128 KiB block otherwise costs hundreds of megabytes.
const MAX_ZAP_BYTES: usize = 32 * 1024 * 1024;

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

/// Every entry of a ZAP object, micro or fat, as `(name, value)` with the name
/// as stored: ZFS only requires valid UTF-8 when the dataset sets `utf8only`,
/// so a name is bytes and is never altered or dropped here.
pub(crate) fn zap_entries_raw<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    order: EndianOrder,
) -> Result<Vec<(Vec<u8>, u64)>> {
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

/// The reserved tail of a micro-ZAP header (after block type, salt and
/// normalization flags).
const MICRO_ZAP_RESERVED: core::ops::Range<usize> = 24..64;

/// [`zap_entries_raw`] for the pool's own bookkeeping ZAPs (feature lists, the
/// dataset tree, the SA registry), whose names are text: A name that isn't
/// UTF-8 there is corruption, not a file name to preserve.
pub(crate) fn zap_entries<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    order: EndianOrder,
) -> Result<Vec<(String, u64)>> {
    zap_entries_raw(members, topo, zap_dnode, order)?
        .into_iter()
        .map(|(name, value)| {
            let name = String::from_utf8(name).map_err(|_| Error::Inconsistent {
                token: "zap_name_utf8",
                where_: Location::Zap { obj: 0 },
            })?;
            Ok((name, value))
        })
        .collect()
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
fn micro_entries(block: &[u8], order: EndianOrder) -> Result<Vec<(Vec<u8>, u64)>> {
    // The header's last 40 bytes are reserved and written as zeros by every
    // format this reader knows. OpenZFS 2.5's TinyZAP (`com.hpe:tinyzap`, not
    // read-only compatible) reuses them. The block's checksum already verified,
    // so set bytes mean a newer layout, not damage, and nothing more is claimed
    // about what they mean.
    if block
        .get(MICRO_ZAP_RESERVED)
        .is_some_and(|reserved| reserved.iter().any(|&b| b != 0))
    {
        return Err(Error::UnsupportedFeature("zap_micro_reserved"));
    }
    let bad = |token| Error::Inconsistent {
        token,
        where_: Location::Zap { obj: 0 },
    };
    with_decoder(block, order, |dec| {
        ZapMicroHeader::from_decoder(dec).map_err(|_| bad("zap_micro"))?;
        if dec.len() % ZapMicroEntry::SIZE != 0 {
            return Err(bad("zap_micro"));
        }
        let mut out = Vec::new();
        while !dec.is_empty() {
            let entry = ZapMicroEntry::from_decoder(dec).map_err(|_| bad("zap_entry"))?;
            let Some(entry) = entry else { continue };
            let end = entry
                .name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(entry.name.len());
            out.push((entry.name[..end].to_vec(), entry.value));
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
) -> Result<Vec<(Vec<u8>, u64)>> {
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
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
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
    let mut budget = LeafBudget::default();
    // A freed leaf leaves a hole (`zap_shrink_enabled` collapses empty ones), so
    // a hole doesn't end the directory: Walk to the last block ID the dnode
    // declares.
    for blkid in leaf_block_ids(zap_dnode.max_block_id)? {
        let Some(block) = read_dnode_block(members, topo, zap_dnode, blkid, order)? else {
            continue;
        };
        if block_type(&block, order) == Some(ZapLeafHeader::BLOCK_TYPE) {
            collect_leaf(&block, chunk_base, nchunks, order, &mut budget, &mut out)?;
        }
    }
    Ok(out)
}

/// The block IDs of a fat ZAP's leaves, after the header block. Block IDs past
/// the cap aren't walked, and saying so beats listing a directory with its later
/// entries missing.
fn leaf_block_ids(max_block_id: u64) -> Result<core::ops::RangeInclusive<u64>> {
    if max_block_id >= MAX_ZAP_LEAF_BLOCKS {
        return Err(Error::Inconsistent {
            token: "zap_blocks_cap",
            where_: Location::Zap { obj: 0 },
        });
    }
    Ok(1..=max_block_id)
}

/// What one fat-ZAP listing has taken so far.
#[derive(Default)]
struct LeafBudget {
    entries: usize,
    bytes: usize,
}

/// Reassemble every entry of one fat-ZAP leaf block into `out`.
fn collect_leaf(
    block: &[u8],
    chunk_base: usize,
    nchunks: usize,
    order: EndianOrder,
    budget: &mut LeafBudget,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    let bad = || Error::Inconsistent {
        token: "zap_leaf_chunk",
        where_: Location::Zap { obj: 0 },
    };
    let too_big = |token| Error::Inconsistent {
        token,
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
        let name_len = usize::from(entry.name_length);
        let value_len = usize::from(entry.value_int_size) * usize::from(entry.value_length);
        if name_len > MAX_ZAP_NAME_BYTES || value_len > MAX_ZAP_VALUE_BYTES {
            return Err(too_big("zap_entry_size"));
        }
        budget.entries += 1;
        budget.bytes += name_len + value_len;
        if budget.entries > MAX_ZAP_ENTRIES {
            return Err(too_big("zap_entries_cap"));
        }
        if budget.bytes > MAX_ZAP_BYTES {
            return Err(too_big("zap_bytes_cap"));
        }
        let name_bytes = collect_chunks(
            block,
            chunk_base,
            nchunks,
            entry.name_chunk,
            name_len,
            order,
        )?;
        let name_end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let name = name_bytes[..name_end].to_vec();

        let value_bytes = collect_chunks(
            block,
            chunk_base,
            nchunks,
            entry.value_chunk,
            value_len,
            order,
        )?;
        out.try_reserve(1).map_err(|_| Error::OutOfMemory {
            site: "zap_entries",
        })?;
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
    let mut out = Vec::new();
    out.try_reserve_exact(cap)
        .map_err(|_| Error::OutOfMemory { site: "zap_chunks" })?;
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
            .find(|(n, _)| n == name.as_bytes())
            .map(|(_, v)| v));
    }
    Ok(zap_lookup(members, topo, zap_dnode, name, order)?.map(|v| v.to_be_bytes().to_vec()))
}

/// Look up one name in a ZAP, returning its `u64` value (an object number).
pub(crate) fn zap_lookup<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    name: &str,
    order: EndianOrder,
) -> Result<Option<u64>> {
    zap_lookup_raw(members, topo, zap_dnode, name.as_bytes(), order)
}

/// [`zap_lookup`] for a name that is bytes, such as a file name.
pub(crate) fn zap_lookup_raw<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    zap_dnode: &Dnode,
    name: &[u8],
    order: EndianOrder,
) -> Result<Option<u64>> {
    Ok(zap_entries_raw(members, topo, zap_dnode, order)?
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synthetic_pool::{dnode, micro_zap, micro_zap_bytes, SyntheticPool};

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

    /// A fat-ZAP leaf block under construction.
    struct Leaf {
        block: Vec<u8>,
        base: usize,
        next: usize,
    }

    impl Leaf {
        fn new(block_size: usize) -> Self {
            let mut block = vec![0u8; block_size];
            block[..8].copy_from_slice(&ZapLeafHeader::BLOCK_TYPE.to_le_bytes());
            let base = ZAP_LEAF_HEADER_SIZE + (1usize << (block_size.trailing_zeros() - 5)) * 2;
            Self {
                block,
                base,
                next: 0,
            }
        }

        fn chunk(&mut self) -> (usize, usize) {
            let index = self.next;
            self.next += 1;
            (index, self.base + index * ZAP_LEAF_CHUNK_SIZE)
        }

        /// A chain of data chunks holding `len` bytes; returns its first chunk.
        fn array(&mut self, data: &[u8], len: usize) -> u16 {
            let count = len.div_ceil(21).max(1);
            let first = self.next;
            for j in 0..count {
                let (index, at) = self.chunk();
                self.block[at] = 251;
                let from = (j * 21).min(data.len());
                let to = ((j + 1) * 21).min(data.len());
                self.block[at + 1..at + 1 + (to - from)].copy_from_slice(&data[from..to]);
                let next = if j + 1 == count {
                    0xffff
                } else {
                    index as u16 + 1
                };
                self.block[at + 22..at + 24].copy_from_slice(&next.to_le_bytes());
            }
            first as u16
        }

        fn entry(&mut self, name: (u16, usize), value: (u16, u8, usize)) {
            let (_, at) = self.chunk();
            self.block[at] = 252;
            self.block[at + 1] = value.1;
            self.block[at + 2..at + 4].copy_from_slice(&0xffffu16.to_le_bytes());
            self.block[at + 4..at + 6].copy_from_slice(&name.0.to_le_bytes());
            self.block[at + 6..at + 8].copy_from_slice(&(name.1 as u16).to_le_bytes());
            self.block[at + 8..at + 10].copy_from_slice(&value.0.to_le_bytes());
            self.block[at + 10..at + 12].copy_from_slice(&(value.2 as u16).to_le_bytes());
        }

        /// An entry with a short name and an 8-byte big-endian value.
        fn number(&mut self, name: &str, value: u64) {
            self.number_bytes(name.as_bytes(), value);
        }

        fn number_bytes(&mut self, name: &[u8], value: u64) {
            let name_chunk = self.array(name, name.len() + 1);
            let value_chunk = self.array(&value.to_be_bytes(), 8);
            self.entry((name_chunk, name.len() + 1), (value_chunk, 8, 1));
        }
    }

    const FAT_BLOCK: usize = 16 * 1024;

    fn fat_header(size: usize) -> Vec<u8> {
        let mut block = vec![0u8; size];
        block[..8].copy_from_slice(&ZAP_FAT_HEADER.to_le_bytes());
        block
    }

    /// A fat ZAP whose block `n` is `blocks[n]` (`None` is a hole), reached
    /// through one level of indirection with `1 << (indirect_shift - 7)` slots.
    fn fat_zap(
        blocks: &[Option<Vec<u8>>],
        indirect_shift: u8,
    ) -> (
        Vec<PoolMember<crate::synthetic_pool::Image>>,
        Topology,
        Dnode,
    ) {
        let mut pool = SyntheticPool::new();
        let mut indirect = Vec::new();
        for block in blocks {
            indirect.extend(match block {
                Some(data) => pool.block_pointer(data, 13, 0),
                None => vec![0u8; 128],
            });
        }
        let top = pool.block_pointer(&indirect, 13, 1);
        let block_sectors = (blocks[0].as_ref().unwrap().len() / 512) as u16;
        let zap = dnode(
            13,
            &[top],
            2,
            indirect_shift,
            block_sectors,
            blocks.len() as u64 - 1,
        );
        let (members, topo) = pool.single_vdev();
        (members, topo, zap)
    }

    fn names(entries: Vec<(String, u64)>) -> Vec<String> {
        entries.into_iter().map(|(name, _)| name).collect()
    }

    #[test]
    fn entries_after_a_freed_leaf_are_still_listed() {
        let mut first = Leaf::new(FAT_BLOCK);
        first.number("early", 1);
        let mut last = Leaf::new(FAT_BLOCK);
        last.number("late", 2);
        let blocks = [
            Some(fat_header(FAT_BLOCK)),
            Some(first.block),
            None,
            Some(last.block),
        ];
        let (mut members, topo, zap) = fat_zap(&blocks, 14);
        let listed = zap_entries(&mut members, &topo, &zap, LITTLE).unwrap();
        assert_eq!(names(listed.clone()), ["early", "late"]);
        assert_eq!(listed[1].1, 2);
        let found = zap_lookup_bytes(&mut members, &topo, &zap, "late", LITTLE).unwrap();
        assert_eq!(found, Some(2u64.to_be_bytes().to_vec()));
    }

    #[test]
    fn a_name_longer_than_any_real_one_is_refused() {
        let mut leaf = Leaf::new(FAT_BLOCK);
        let name = leaf.array(b"x", 3000);
        let value = leaf.array(&1u64.to_be_bytes(), 8);
        leaf.entry((name, 3000), (value, 8, 1));
        let blocks = [Some(fat_header(FAT_BLOCK)), Some(leaf.block)];
        let (mut members, topo, zap) = fat_zap(&blocks, 14);
        let got = zap_entries(&mut members, &topo, &zap, LITTLE).map(|listed| listed.len());
        assert!(
            matches!(
                got,
                Err(Error::Inconsistent {
                    token: "zap_entry_size",
                    ..
                })
            ),
            "{got:?}"
        );
    }

    /// Entries sharing one name and one value chain, 2,700 of them over a
    /// 128 KiB block, each claiming 50 KB: Which is 135 MB for one block.
    #[test]
    fn one_leaf_cannot_claim_hundreds_of_megabytes() {
        const SIZE: usize = 128 * 1024;
        let mut leaf = Leaf::new(SIZE);
        let name = leaf.array(b"a", 1);
        let value = leaf.array(b"v", 50_400);
        for _ in 0..2_700 {
            leaf.entry((name, 1), (value, 1, 50_400));
        }
        let blocks = [Some(fat_header(SIZE)), Some(leaf.block)];
        let (mut members, topo, zap) = fat_zap(&blocks, 14);
        let got = zap_entries(&mut members, &topo, &zap, LITTLE).map(|listed| listed.len());
        assert!(
            matches!(
                got,
                Err(Error::Inconsistent {
                    token: "zap_bytes_cap",
                    ..
                })
            ),
            "{got:?}"
        );
    }

    /// One leaf pointed to by a thousand block IDs lists its entries a
    /// thousand times over.
    #[test]
    fn a_leaf_referenced_many_times_cannot_list_without_end() {
        let mut leaf = Leaf::new(FAT_BLOCK);
        let name = leaf.array(b"a", 1);
        let value = leaf.array(&1u64.to_be_bytes(), 8);
        while leaf.next < 636 {
            leaf.entry((name, 1), (value, 8, 1));
        }
        let mut pool = SyntheticPool::new();
        let header = pool.block_pointer(&fat_header(FAT_BLOCK), 13, 0);
        let shared = pool.block_pointer(&leaf.block, 13, 0);
        let mut indirect = header;
        for _ in 0..1_000 {
            indirect.extend(&shared);
        }
        let top = pool.block_pointer(&indirect, 13, 1);
        let zap = dnode(13, &[top], 2, 17, (FAT_BLOCK / 512) as u16, 1_000);
        let (mut members, topo) = pool.single_vdev();
        let got = zap_entries(&mut members, &topo, &zap, LITTLE).map(|listed| listed.len());
        assert!(
            matches!(
                got,
                Err(Error::Inconsistent {
                    token: "zap_entries_cap",
                    ..
                })
            ),
            "{got:?}"
        );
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

    /// A micro ZAP holding `entries` in one direct block.
    fn micro_zap_object(
        block: &[u8],
    ) -> (
        Vec<PoolMember<crate::synthetic_pool::Image>>,
        Topology,
        Dnode,
    ) {
        let mut pool = SyntheticPool::new();
        let pointer = pool.block_pointer(block, 13, 0);
        let sectors = (block.len() / 512) as u16;
        let zap = dnode(13, &[pointer], 1, 14, sectors, 0);
        let (members, topo) = pool.single_vdev();
        (members, topo, zap)
    }

    /// A header whose reserved bytes (24 to 63) are in use is a micro-ZAP
    /// form this reader doesn't know, so it must say so instead of calling
    /// the block corrupt.
    #[test]
    fn a_micro_zap_header_with_reserved_bytes_in_use_is_unsupported() {
        for at in [24, 30, 40, 63] {
            let mut block = micro_zap(&[("a", 1)]);
            block[at] = 1;
            let (mut members, topo, zap) = micro_zap_object(&block);
            let listed = zap_entries(&mut members, &topo, &zap, LITTLE);
            assert_eq!(
                listed,
                Err(Error::UnsupportedFeature("zap_micro_reserved")),
                "byte {at}"
            );
            let found = zap_lookup_bytes(&mut members, &topo, &zap, "a", LITTLE);
            assert_eq!(
                found,
                Err(Error::UnsupportedFeature("zap_micro_reserved")),
                "byte {at}"
            );
        }
    }

    const BAD_A: &[u8] = b"caf\xe9";
    const BAD_B: &[u8] = b"caf\xea";

    #[test]
    fn one_bad_name_does_not_break_a_lookup_of_another_in_a_micro_zap() {
        let block = micro_zap_bytes(&[(BAD_A, 1), (b"good", 2), (BAD_B, 3)]);
        let (mut members, topo, zap) = micro_zap_object(&block);
        let found = zap_lookup(&mut members, &topo, &zap, "good", LITTLE);
        assert_eq!(found, Ok(Some(2)));
    }

    #[test]
    fn a_micro_zap_lists_names_that_are_not_utf8_exactly_as_stored() {
        let block = micro_zap_bytes(&[(BAD_A, 1), (b"good", 2), (BAD_B, 3)]);
        let (mut members, topo, zap) = micro_zap_object(&block);
        let listed = zap_entries_raw(&mut members, &topo, &zap, LITTLE).unwrap();
        let want: Vec<(Vec<u8>, u64)> = vec![
            (BAD_A.to_vec(), 1),
            (b"good".to_vec(), 2),
            (BAD_B.to_vec(), 3),
        ];
        assert_eq!(listed, want);
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, BAD_B, LITTLE),
            Ok(Some(3))
        );
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, b"caf", LITTLE),
            Ok(None)
        );
    }

    /// The pool's own text ZAPs (features, datasets) keep refusing a name that
    /// isn't text, with a typed error rather than a changed name.
    #[test]
    fn a_text_zap_with_a_name_that_is_not_utf8_is_an_error() {
        let block = micro_zap_bytes(&[(BAD_A, 1)]);
        let (mut members, topo, zap) = micro_zap_object(&block);
        assert!(matches!(
            zap_entries(&mut members, &topo, &zap, LITTLE),
            Err(Error::Inconsistent {
                token: "zap_name_utf8",
                ..
            })
        ));
    }

    #[test]
    fn a_fat_zap_lists_two_different_bad_names_as_two_names() {
        let mut leaf = Leaf::new(FAT_BLOCK);
        leaf.number_bytes(BAD_A, 1);
        leaf.number_bytes(BAD_B, 2);
        leaf.number_bytes(b"good", 3);
        let blocks = [Some(fat_header(FAT_BLOCK)), Some(leaf.block)];
        let (mut members, topo, zap) = fat_zap(&blocks, 14);
        let listed = zap_entries_raw(&mut members, &topo, &zap, LITTLE).unwrap();
        let want: Vec<(Vec<u8>, u64)> = vec![
            (BAD_A.to_vec(), 1),
            (BAD_B.to_vec(), 2),
            (b"good".to_vec(), 3),
        ];
        assert_eq!(listed, want);
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, BAD_A, LITTLE),
            Ok(Some(1))
        );
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, BAD_B, LITTLE),
            Ok(Some(2))
        );
    }

    /// A name with the replacement character in it is a different name from
    /// every byte string that merely decodes to it.
    #[test]
    fn a_name_holding_u_fffd_is_not_confused_with_a_bad_byte() {
        let replacement = "caf\u{fffd}".as_bytes();
        let mut leaf = Leaf::new(FAT_BLOCK);
        leaf.number_bytes(replacement, 1);
        leaf.number_bytes(BAD_A, 2);
        let blocks = [Some(fat_header(FAT_BLOCK)), Some(leaf.block)];
        let (mut members, topo, zap) = fat_zap(&blocks, 14);
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, BAD_A, LITTLE),
            Ok(Some(2))
        );
        assert_eq!(
            zap_lookup_raw(&mut members, &topo, &zap, replacement, LITTLE),
            Ok(Some(1))
        );
    }

    #[test]
    fn a_fat_zap_that_declares_more_blocks_than_the_cap_is_an_error() {
        assert_eq!(leaf_block_ids(0).unwrap().next(), None);
        assert_eq!(leaf_block_ids(MAX_ZAP_LEAF_BLOCKS - 1), Ok(1..=65_535));
        assert_eq!(
            leaf_block_ids(MAX_ZAP_LEAF_BLOCKS),
            Err(Error::Inconsistent {
                token: "zap_blocks_cap",
                where_: Location::Zap { obj: 0 },
            })
        );
    }

    #[test]
    fn a_plain_micro_zap_still_lists() {
        let block = micro_zap(&[("a", 1), ("b", 2)]);
        let (mut members, topo, zap) = micro_zap_object(&block);
        let listed = zap_entries(&mut members, &topo, &zap, LITTLE).unwrap();
        assert_eq!(listed, [("a".into(), 1), ("b".into(), 2)]);
    }
}
