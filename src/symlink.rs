// SPDX-License-Identifier: MIT OR Apache-2.0
//! Symlink targets and regular-file sizes.
//!
//! Both live in system attributes (`ZPL_SYMLINK`, `ZPL_SIZE`) or, on a dataset
//! from before them, in the znode. A symlink on a dataset with system attributes (every pool OpenZFS creates
//! today) keeps its target in the `ZPL_SYMLINK` attribute, a variable-length
//! attribute that lives in the dnode's bonus buffer when the target fits and in
//! the spill block when it doesn't. Locating it means reading the dataset's SA
//! registry and layouts, because the attributes in front of it include other
//! variable-length ones (an ACL) whose lengths sit in the buffer's header, so no
//! fixed offset works. A dataset from before system attributes (ZPL version 4 or
//! lower) stores the target after the 264-byte znode in the bonus buffer, or in
//! the dnode's first data block when it doesn't fit there. A file's size is
//! found the same way, through the registry and the layout, and a pre-SA file's
//! size sits in the znode at `zp_size`, where a symlink's length does too.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::ops::Range;

use crate::{
    block_read::{BlockRead, PoolMember},
    dataset::Dataset,
    error::{Error, Location, Result},
    file::{read_dnode_range, with_decoder},
    phys::{BlockPointer, DmuType, Dnode, EndianOrder},
    vdev::{read_block_pointer, Topology},
    walk::{read_object_dnode, zap_entries, zap_lookup, zap_lookup_bytes, ObjectDnode},
    MAX_SYMLINK_BYTES,
};

const ZPL_MASTER_NODE: u64 = 1;
const SA_MAGIC: u32 = 0x002F_505A;
const SA_HEADER_FIXED: usize = 6;
const SYMLINK_ATTR: &str = "ZPL_SYMLINK";
const SIZE_ATTR: &str = "ZPL_SIZE";
/// A real registry holds about two dozen attributes; the bound keeps a hostile
/// registry ZAP from driving unbounded work.
const MAX_SA_ATTRS: usize = 1024;
const MAX_LAYOUT_ATTRS: usize = 1024;
/// Size of `znode_phys_t`, where a pre-SA symlink target starts in the bonus.
const ZNODE_PHYS_SIZE: usize = 264;
/// Offset of `zp_size` in `znode_phys_t`.
const ZNODE_SIZE_OFFSET: usize = 80;

fn inconsistent(token: &'static str, obj: u64) -> Error {
    Error::Inconsistent {
        token,
        where_: Location::Dnode { obj },
    }
}

fn array<const N: usize>(bytes: &[u8], off: usize) -> Option<[u8; N]> {
    bytes.get(off..)?.first_chunk::<N>().copied()
}

fn get_u16(bytes: &[u8], off: usize, order: EndianOrder) -> Option<u16> {
    let raw = array::<2>(bytes, off)?;
    Some(match order {
        EndianOrder::Big => u16::from_be_bytes(raw),
        EndianOrder::Little => u16::from_le_bytes(raw),
    })
}

fn get_u32(bytes: &[u8], off: usize, order: EndianOrder) -> Option<u32> {
    let raw = array::<4>(bytes, off)?;
    Some(match order {
        EndianOrder::Big => u32::from_be_bytes(raw),
        EndianOrder::Little => u32::from_le_bytes(raw),
    })
}

fn get_u64(bytes: &[u8], off: usize, order: EndianOrder) -> Option<u64> {
    let raw = array::<8>(bytes, off)?;
    Some(match order {
        EndianOrder::Big => u64::from_be_bytes(raw),
        EndianOrder::Little => u64::from_le_bytes(raw),
    })
}

/// SA attributes start on 8-byte boundaries.
fn align8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|v| v & !7)
}

/// A bonus or spill buffer's header: `(layout number, header bytes)`. `None` is a
/// buffer with no attributes at all (a fresh or encrypted object).
fn sa_header(buf: &[u8], order: EndianOrder, obj: u64) -> Result<Option<(u16, usize)>> {
    let bad = || inconsistent("sa_header", obj);
    let magic = get_u32(buf, 0, order).ok_or_else(bad)?;
    let info = get_u16(buf, 4, order).ok_or_else(bad)?;
    if magic == 0 && info == 0 {
        return Ok(None);
    }
    if magic != SA_MAGIC {
        return Err(bad());
    }
    // A layout number of zero means the default layout, 1.
    let layout = (info & 0x3ff).max(1);
    let hdrsz = usize::from(info >> 10) * 8;
    Ok(Some((layout, hdrsz)))
}

/// The byte range of attribute `want` in a bonus or spill buffer laid out as
/// `layout`. The header holds one `u16` length per variable-length attribute
/// (registered length 0), in layout order, then every attribute follows at the
/// next 8-byte boundary.
fn locate_attr(
    buf: &[u8],
    order: EndianOrder,
    hdrsz: usize,
    layout: &[u16],
    registered: &BTreeMap<u16, u16>,
    want: u16,
    obj: u64,
) -> Result<Option<Range<usize>>> {
    let mut variable = 0usize;
    for attr in layout {
        match registered.get(attr) {
            Some(0) => variable += 1,
            Some(_) => {}
            None => return Err(inconsistent("sa_attr_unregistered", obj)),
        }
    }
    let lengths_end = variable
        .checked_mul(2)
        .and_then(|n| n.checked_add(SA_HEADER_FIXED))
        .ok_or_else(|| inconsistent("sa_hdr_size", obj))?;
    let data_start = align8(lengths_end).ok_or_else(|| inconsistent("sa_hdr_size", obj))?;
    if data_start != hdrsz {
        return Err(inconsistent("sa_hdr_size", obj));
    }

    let mut offset = data_start;
    let mut next_length = 0usize;
    for attr in layout {
        let length = match registered.get(attr) {
            Some(0) => {
                let at = next_length
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(SA_HEADER_FIXED))
                    .ok_or_else(|| inconsistent("sa_length_oob", obj))?;
                next_length += 1;
                get_u16(buf, at, order).ok_or_else(|| inconsistent("sa_length_oob", obj))?
            }
            Some(fixed) => *fixed,
            None => return Err(inconsistent("sa_attr_unregistered", obj)),
        };
        let end = offset
            .checked_add(usize::from(length))
            .filter(|end| *end <= buf.len())
            .ok_or_else(|| inconsistent("sa_attr_oob", obj))?;
        if *attr == want {
            return Ok(Some(offset..end));
        }
        offset = align8(end).ok_or_else(|| inconsistent("sa_attr_oob", obj))?;
    }
    Ok(None)
}

/// A dataset's system-attribute registry, with each attribute's registered length
/// (0 for variable) and the numbers given to `ZPL_SYMLINK` and `ZPL_SIZE`, plus
/// the ZAP of layouts, which is read one layout at a time.
struct SaTables {
    registered: BTreeMap<u16, u16>,
    symlink: Option<u16>,
    size: Option<u16>,
    layouts: Dnode,
}

impl SaTables {
    fn load<R: BlockRead>(
        members: &mut [PoolMember<R>],
        topo: &Topology,
        ds: &Dataset,
        order: EndianOrder,
    ) -> Result<Self> {
        let master = read_object_dnode(members, topo, &ds.meta_dnode, ZPL_MASTER_NODE, order)?;
        let sa_obj = zap_lookup(members, topo, &master, "SA_ATTRS", order)?
            .ok_or_else(|| inconsistent("sa_master", ZPL_MASTER_NODE))?;
        let sa_master = read_object_dnode(members, topo, &ds.meta_dnode, sa_obj, order)?;
        let mut tables = |name: &'static str| -> Result<Dnode> {
            let obj = zap_lookup(members, topo, &sa_master, name, order)?
                .ok_or_else(|| inconsistent("sa_master", sa_obj))?;
            read_object_dnode(members, topo, &ds.meta_dnode, obj, order)
        };
        let registry = tables("REGISTRY")?;
        let layouts = tables("LAYOUTS")?;

        let entries = zap_entries(members, topo, &registry, order)?;
        if entries.len() > MAX_SA_ATTRS {
            return Err(inconsistent("sa_registry_size", sa_obj));
        }
        let mut registered = BTreeMap::new();
        let mut symlink = None;
        let mut size = None;
        for (name, value) in entries {
            // The registration word holds the attribute number in bits 0 to 15 and its length in bits 24 to 39.
            let number = (value & 0xffff) as u16;
            let length = ((value >> 24) & 0xffff) as u16;
            if name == SYMLINK_ATTR {
                symlink = Some(number);
            } else if name == SIZE_ATTR {
                size = Some(number);
            }
            registered.insert(number, length);
        }
        Ok(Self {
            registered,
            symlink,
            size,
            layouts,
        })
    }

    fn layout<R: BlockRead>(
        &self,
        members: &mut [PoolMember<R>],
        topo: &Topology,
        number: u16,
        order: EndianOrder,
    ) -> Result<Vec<u16>> {
        let name: String = format!("{number}");
        let raw = zap_lookup_bytes(members, topo, &self.layouts, &name, order)?
            .ok_or_else(|| inconsistent("sa_layout_missing", u64::from(number)))?;
        if raw.len() % 2 != 0 || raw.len() / 2 > MAX_LAYOUT_ATTRS {
            return Err(inconsistent("sa_layout_size", u64::from(number)));
        }
        // ZAP integers are stored big-endian whatever the pool's byte order.
        Ok(raw
            .chunks_exact(2)
            .filter_map(|pair| pair.first_chunk::<2>().copied())
            .map(u16::from_be_bytes)
            .collect())
    }

    fn find_in<R: BlockRead>(
        &self,
        members: &mut [PoolMember<R>],
        topo: &Topology,
        buf: &[u8],
        order: EndianOrder,
        want: u16,
        obj: u64,
    ) -> Result<Option<Range<usize>>> {
        let Some((number, hdrsz)) = sa_header(buf, order, obj)? else {
            return Ok(None);
        };
        let layout = self.layout(members, topo, number, order)?;
        locate_attr(buf, order, hdrsz, &layout, &self.registered, want, obj)
    }
}

fn capped(range: &Range<usize>, buf: &[u8]) -> Result<Vec<u8>> {
    let len = range.len();
    if len > MAX_SYMLINK_BYTES {
        return Err(Error::FileTooLarge {
            size: len as u64,
            max: MAX_SYMLINK_BYTES as u64,
        });
    }
    buf.get(range.clone())
        .map(<[u8]>::to_vec)
        .ok_or(inconsistent("sa_attr_oob", 0))
}

fn sa_target<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    ds: &Dataset,
    object: &ObjectDnode,
    obj: u64,
    order: EndianOrder,
) -> Result<Vec<u8>> {
    let tables = SaTables::load(members, topo, ds, order)?;
    let want = tables
        .symlink
        .ok_or(Error::UnsupportedFeature("sa_symlink_attr"))?;
    if let Some(range) = tables.find_in(members, topo, &object.bonus, order, want, obj)? {
        return capped(&range, &object.bonus);
    }
    let spill = read_spill(members, topo, object, order, obj)?
        .ok_or_else(|| inconsistent("sa_no_symlink", obj))?;
    let range = tables
        .find_in(members, topo, &spill, order, want, obj)?
        .ok_or_else(|| inconsistent("sa_no_symlink", obj))?;
    capped(&range, &spill)
}

/// The object's spill block, when it has one.
fn read_spill<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    object: &ObjectDnode,
    order: EndianOrder,
    obj: u64,
) -> Result<Option<Vec<u8>>> {
    let Some(raw) = &object.spill else {
        return Ok(None);
    };
    let bp = with_decoder(raw, order, BlockPointer::from_decoder)
        .map_err(|_| inconsistent("spill_bp", obj))?
        .ok_or_else(|| inconsistent("spill_hole", obj))?;
    read_block_pointer(members, topo, &bp).map(Some)
}

/// The 8-byte attribute `want` as a number. A registered length other than 8 is
/// corrupt, since `ZPL_SIZE` is a 64-bit attribute.
fn attr_u64(
    buf: &[u8],
    order: EndianOrder,
    range: Option<Range<usize>>,
    obj: u64,
) -> Result<Option<u64>> {
    let Some(range) = range else {
        return Ok(None);
    };
    if range.len() != 8 {
        return Err(inconsistent("sa_size_len", obj));
    }
    get_u64(buf, range.start, order)
        .map(Some)
        .ok_or_else(|| inconsistent("sa_attr_oob", obj))
}

fn sa_size<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    ds: &Dataset,
    object: &ObjectDnode,
    obj: u64,
    order: EndianOrder,
) -> Result<u64> {
    let tables = SaTables::load(members, topo, ds, order)?;
    let want = tables
        .size
        .ok_or(Error::UnsupportedFeature("sa_size_attr"))?;
    let in_bonus = tables.find_in(members, topo, &object.bonus, order, want, obj)?;
    if let Some(size) = attr_u64(&object.bonus, order, in_bonus, obj)? {
        return Ok(size);
    }
    let spill = read_spill(members, topo, object, order, obj)?
        .ok_or_else(|| inconsistent("sa_no_size", obj))?;
    let in_spill = tables.find_in(members, topo, &spill, order, want, obj)?;
    attr_u64(&spill, order, in_spill, obj)?.ok_or_else(|| inconsistent("sa_no_size", obj))
}

/// A pre-SA object's size, from `zp_size` in the znode.
fn znode_size(bonus: &[u8], order: EndianOrder, obj: u64) -> Result<u64> {
    get_u64(bonus, ZNODE_SIZE_OFFSET, order).ok_or_else(|| inconsistent("znode_bonus", obj))
}

/// The logical size of the regular file whose dnode is `object`, wherever its
/// dataset keeps it.
pub(crate) fn file_size<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    ds: &Dataset,
    object: &ObjectDnode,
    obj: u64,
    order: EndianOrder,
) -> Result<u64> {
    match object.dnode.bonus_type {
        DmuType::SystemAttribute => sa_size(members, topo, ds, object, obj, order),
        DmuType::Znode => znode_size(&object.bonus, order, obj),
        _ => Err(Error::UnsupportedFeature("sa_layout")),
    }
}

/// A pre-SA symlink's declared length and, when it fits after the znode, the
/// target itself from the bonus buffer.
fn znode_link(bonus: &[u8], order: EndianOrder, obj: u64) -> Result<(usize, Option<&[u8]>)> {
    let size = znode_size(bonus, order, obj)?;
    let len = usize::try_from(size)
        .ok()
        .filter(|len| *len <= MAX_SYMLINK_BYTES)
        .ok_or(Error::FileTooLarge {
            size,
            max: MAX_SYMLINK_BYTES as u64,
        })?;
    let end = ZNODE_PHYS_SIZE
        .checked_add(len)
        .ok_or_else(|| inconsistent("znode_bonus", obj))?;
    Ok((len, bonus.get(ZNODE_PHYS_SIZE..end)))
}

fn znode_target<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    object: &ObjectDnode,
    obj: u64,
    order: EndianOrder,
) -> Result<Vec<u8>> {
    let (len, inline) = znode_link(&object.bonus, order, obj)?;
    match inline {
        Some(target) => Ok(target.to_vec()),
        None => read_dnode_range(members, topo, &object.dnode, 0, len, order),
    }
}

/// Read the target of the symlink whose dnode is `object`.
pub(crate) fn read_target<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    ds: &Dataset,
    object: &ObjectDnode,
    obj: u64,
    order: EndianOrder,
) -> Result<Vec<u8>> {
    match object.dnode.bonus_type {
        DmuType::SystemAttribute => sa_target(members, topo, ds, object, obj, order),
        DmuType::Znode => znode_target(members, topo, object, obj, order),
        _ => Err(Error::UnsupportedFeature("symlink_bonus")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODE: u16 = 5;
    const SIZE: u16 = 6;
    const DACL: u16 = 18;
    const SYMLINK: u16 = 16;

    fn registry() -> BTreeMap<u16, u16> {
        BTreeMap::from([(MODE, 8), (SIZE, 8), (DACL, 0), (SYMLINK, 0)])
    }

    /// A bonus buffer for layout [MODE, SIZE, DACL, SYMLINK], with a 16-byte header
    /// holding the two variable lengths, then each attribute padded to 8 bytes.
    fn bonus(acl_len: u16, target: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&SA_MAGIC.to_le_bytes());
        buf.extend_from_slice(&((2u16 << 10) | 2).to_le_bytes());
        buf.extend_from_slice(&acl_len.to_le_bytes());
        buf.extend_from_slice(&(target.len() as u16).to_le_bytes());
        buf.resize(16, 0);
        buf.extend_from_slice(&0o120_777u64.to_le_bytes());
        buf.extend_from_slice(&(target.len() as u64).to_le_bytes());
        buf.extend(core::iter::repeat_n(0xAA, usize::from(acl_len)));
        buf.resize(buf.len().next_multiple_of(8), 0);
        buf.extend_from_slice(target);
        buf
    }

    fn find(buf: &[u8]) -> Result<Option<Range<usize>>> {
        let (number, hdrsz) = sa_header(buf, EndianOrder::Little, 7)?.unwrap();
        assert_eq!(number, 2);
        locate_attr(
            buf,
            EndianOrder::Little,
            hdrsz,
            &[MODE, SIZE, DACL, SYMLINK],
            &registry(),
            SYMLINK,
            7,
        )
    }

    #[test]
    fn target_follows_the_variable_length_acl() {
        for acl_len in [0u16, 1, 8, 36, 52] {
            let buf = bonus(acl_len, b"vmlinuz-6.12.0-test");
            let range = find(&buf).unwrap().unwrap();
            assert_eq!(
                buf.get(range).unwrap(),
                b"vmlinuz-6.12.0-test",
                "acl {acl_len}"
            );
        }
    }

    #[test]
    fn attribute_missing_from_the_layout_is_none() {
        // Layout [MODE, SIZE] has no variable attributes and an 8-byte header.
        let mut buf = Vec::new();
        buf.extend_from_slice(&SA_MAGIC.to_le_bytes());
        buf.extend_from_slice(&((1u16 << 10) | 2).to_le_bytes());
        buf.resize(8, 0);
        buf.resize(24, 0);
        let found = locate_attr(
            &buf,
            EndianOrder::Little,
            8,
            &[MODE, SIZE],
            &registry(),
            SYMLINK,
            7,
        );
        assert_eq!(found, Ok(None));
    }

    #[test]
    fn truncated_bonus_is_refused() {
        let full = bonus(36, b"vmlinuz-6.12.0-test");
        for cut in 0..full.len() {
            let short = full.get(..cut).unwrap();
            if let Ok(Some(range)) = find_or_err(short) {
                assert!(range.end <= short.len());
            }
        }
        assert!(find_or_err(full.get(..full.len() - 1).unwrap()).is_err());
    }

    fn find_or_err(buf: &[u8]) -> Result<Option<Range<usize>>> {
        match sa_header(buf, EndianOrder::Little, 7)? {
            None => Ok(None),
            Some((_, hdrsz)) => locate_attr(
                buf,
                EndianOrder::Little,
                hdrsz,
                &[MODE, SIZE, DACL, SYMLINK],
                &registry(),
                SYMLINK,
                7,
            ),
        }
    }

    #[test]
    fn huge_declared_length_is_refused() {
        let mut buf = bonus(0, b"abc");
        buf.get_mut(6..8)
            .unwrap()
            .copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(find(&buf).is_err());
        let mut buf = bonus(0, b"abc");
        buf.get_mut(8..10)
            .unwrap()
            .copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(find(&buf).is_err());
    }

    #[test]
    fn header_size_must_match_the_layout() {
        let mut buf = bonus(0, b"abc");
        buf.get_mut(4..6)
            .unwrap()
            .copy_from_slice(&((3u16 << 10) | 2).to_le_bytes());
        assert!(find(&buf).is_err());
    }

    #[test]
    fn unregistered_attribute_is_refused() {
        let buf = bonus(0, b"abc");
        let (_, hdrsz) = sa_header(&buf, EndianOrder::Little, 7).unwrap().unwrap();
        let found = locate_attr(
            &buf,
            EndianOrder::Little,
            hdrsz,
            &[MODE, 999, SYMLINK],
            &registry(),
            SYMLINK,
            7,
        );
        assert!(found.is_err());
    }

    #[test]
    fn bad_magic_is_refused_and_empty_header_is_empty() {
        assert!(sa_header(&[1, 2, 3, 4, 0, 0, 0, 0], EndianOrder::Little, 7).is_err());
        assert_eq!(sa_header(&[0; 8], EndianOrder::Little, 7), Ok(None));
        assert!(sa_header(&[0; 3], EndianOrder::Little, 7).is_err());
    }

    fn znode_bonus(size: u64, bonus_len: usize) -> Vec<u8> {
        let mut bonus = vec![0u8; bonus_len.max(ZNODE_PHYS_SIZE)];
        bonus
            .get_mut(ZNODE_SIZE_OFFSET..ZNODE_SIZE_OFFSET + 8)
            .unwrap()
            .copy_from_slice(&size.to_le_bytes());
        if let Some(tail) = bonus.get_mut(ZNODE_PHYS_SIZE..) {
            tail.fill(b'x');
        }
        bonus
    }

    #[test]
    fn znode_target_sits_in_the_bonus_when_it_fits() {
        let bonus = znode_bonus(5, ZNODE_PHYS_SIZE + 5);
        assert_eq!(
            znode_link(&bonus, EndianOrder::Little, 9),
            Ok((5, Some(&b"xxxxx"[..])))
        );
    }

    #[test]
    fn znode_target_that_does_not_fit_is_in_the_data_block() {
        let bonus = znode_bonus(100, ZNODE_PHYS_SIZE + 5);
        assert_eq!(znode_link(&bonus, EndianOrder::Little, 9), Ok((100, None)));
    }

    #[test]
    fn znode_hostile_sizes_are_refused() {
        for size in [4097, u64::MAX, u64::from(u32::MAX)] {
            let bonus = znode_bonus(size, ZNODE_PHYS_SIZE);
            assert!(matches!(
                znode_link(&bonus, EndianOrder::Little, 9),
                Err(Error::FileTooLarge { .. })
            ));
        }
        assert!(znode_link(&[0; 85], EndianOrder::Little, 9).is_err());
        assert!(znode_link(&[], EndianOrder::Little, 9).is_err());
    }

    #[test]
    fn target_over_the_cap_is_refused_even_when_the_buffer_holds_it() {
        let target = vec![b'a'; MAX_SYMLINK_BYTES + 1];
        let buf = bonus(0, &target);
        let range = find(&buf).unwrap().unwrap();
        assert_eq!(
            capped(&range, &buf),
            Err(Error::FileTooLarge {
                size: (MAX_SYMLINK_BYTES + 1) as u64,
                max: MAX_SYMLINK_BYTES as u64
            })
        );
        let at_cap = bonus(0, &target[..MAX_SYMLINK_BYTES]);
        let range = find(&at_cap).unwrap().unwrap();
        assert_eq!(capped(&range, &at_cap).unwrap().len(), MAX_SYMLINK_BYTES);
    }

    #[test]
    fn many_variable_attributes_pad_the_header() {
        // Seven variable attributes need 6 + 14 = 20 bytes, padded to 24.
        let layout = [DACL; 7];
        let mut buf = Vec::new();
        buf.extend_from_slice(&SA_MAGIC.to_le_bytes());
        buf.extend_from_slice(&((3u16 << 10) | 2).to_le_bytes());
        for _ in 0..7 {
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        buf.resize(24, 0);
        let found = locate_attr(
            &buf,
            EndianOrder::Little,
            24,
            &layout,
            &registry(),
            SYMLINK,
            7,
        );
        assert_eq!(found, Ok(None));
    }

    const UID: u16 = 7;

    /// A bonus buffer for `layout` whose 8-byte attributes carry the values
    /// given, with the header the layout needs (no variable-length attribute).
    fn fixed_bonus(layout: &[(u16, u64)]) -> Vec<u8> {
        let hdrsz = 8;
        let mut buf = Vec::new();
        buf.extend_from_slice(&SA_MAGIC.to_le_bytes());
        buf.extend_from_slice(&(((hdrsz / 8) as u16) << 10 | 9).to_le_bytes());
        buf.resize(hdrsz, 0);
        for (_, value) in layout {
            buf.extend_from_slice(&value.to_le_bytes());
        }
        buf
    }

    fn size_in(layout: &[(u16, u64)]) -> Result<Option<u64>> {
        let buf = fixed_bonus(layout);
        let (_, hdrsz) = sa_header(&buf, EndianOrder::Little, 7).unwrap().unwrap();
        let attrs: Vec<u16> = layout.iter().map(|(attr, _)| *attr).collect();
        let mut registered = registry();
        registered.insert(UID, 8);
        let range = locate_attr(
            &buf,
            EndianOrder::Little,
            hdrsz,
            &attrs,
            &registered,
            SIZE,
            7,
        )?;
        attr_u64(&buf, EndianOrder::Little, range, 7)
    }

    /// A file whose attributes were rewritten after creation can lay `ZPL_SIZE`
    /// anywhere; offset 8 holds whatever comes second.
    #[test]
    fn size_is_found_wherever_the_layout_puts_it() {
        assert_eq!(size_in(&[(MODE, 0o100_644), (SIZE, 4096)]), Ok(Some(4096)));
        assert_eq!(
            size_in(&[(MODE, 0o100_644), (UID, 1000), (SIZE, 777)]),
            Ok(Some(777))
        );
        assert_eq!(
            size_in(&[(UID, 1000), (MODE, 0o100_644), (SIZE, 1 << 33)]),
            Ok(Some(1 << 33))
        );
        assert_eq!(size_in(&[(MODE, 0o100_644), (UID, 1000)]), Ok(None));
    }

    #[test]
    fn a_size_attribute_that_is_not_eight_bytes_is_refused() {
        assert_eq!(
            attr_u64(&[0; 16], EndianOrder::Little, Some(0..4), 7),
            Err(inconsistent("sa_size_len", 7))
        );
        assert_eq!(
            attr_u64(&[0; 4], EndianOrder::Little, Some(0..8), 7),
            Err(inconsistent("sa_attr_oob", 7))
        );
    }

    #[test]
    fn a_znode_keeps_the_file_size_at_zp_size() {
        let bonus = znode_bonus(123_456, ZNODE_PHYS_SIZE);
        assert_eq!(znode_size(&bonus, EndianOrder::Little, 9), Ok(123_456));
        assert!(znode_size(&bonus[..85], EndianOrder::Little, 9).is_err());
    }
}
