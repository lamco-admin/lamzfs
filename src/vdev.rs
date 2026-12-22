// SPDX-License-Identifier: MIT OR Apache-2.0
//! Vdev topology + DVA routing, and the one primitive that reads, verifies, and
//! decompresses a single block pointer.
//!
//! A block pointer's Data Virtual Address `(vdev, offset, asize)` names a logical
//! location in the pool; this module maps it to physical reads on the member
//! devices. For a single leaf there is one copy; for a mirror every child holds
//! the same bytes, so a child that fails its checksum is retried against the next
//! (the read side of ZFS self-healing). RAIDZ1 stripes data across columns; the
//! healthy read concatenates the data columns, and a missing or failing column is
//! rebuilt by XOR against parity. raidz2/3 and dRAID are rejected at import.

use alloc::{vec, vec::Vec};

use crate::{
    block_read::{read_exact, BlockRead, PoolMember},
    cksum::verify_block,
    compress::decompress,
    error::{Error, Location, Result},
    phys::{BlockPointer, BlockPointerRegular, Dva},
};

/// Bytes reserved at the front of every leaf vdev before allocatable space:
/// the L0+L1 labels (2 × 256 KiB) plus the 3.5 MiB boot block = 4 MiB. A DVA
/// `offset` of 0 maps to this byte. (rzfs `BootBlock::BLOCK_DEVICE_OFFSET` +
/// `BootBlock::SIZE`.)
pub(crate) const LABEL_RESERVE: u64 = 4 * 1024 * 1024;

/// On-disk sector shift (512-byte sectors); DVA offsets and bp sizes are counted
/// in these.
const SECTOR_SHIFT: u32 = 9;

/// The 1 MiB bit of a DVA offset, which counts 512-byte sectors.
const ODD_MEBIBYTE_SECTOR_BIT: u64 = 1 << (20 - SECTOR_SHIFT);

/// Largest valid vdev `ashift` (ZFS `ASHIFT_MAX`, 16 → 64 KiB sectors). A config
/// claiming more is corrupt or hostile; rejecting it keeps the raidz geometry
/// shifts (`>> (ashift - 9)`, `>> ashift`) below the 64-bit overflow boundary.
const ASHIFT_MAX: u8 = 16;

/// The pool's single top-level vdev and the pool's checksum salt.
pub(crate) struct Topology {
    /// The vdev layout.
    pub layout: Layout,
    /// The pool's checksum salt (`org.illumos:checksum_salt` in the MOS object
    /// directory), which keys the salted checksums such as BLAKE3. `None` until
    /// the MOS has been read, and in pools that never needed one.
    pub checksum_salt: Option<[u8; 32]>,
}

/// The single top-level vdev, expressed as indices into the imported member
/// set: a single leaf, a mirror or a RAID-Z1.
pub(crate) enum Layout {
    /// One leaf device (member index).
    Single(usize),
    /// A mirror: every child holds the same data; read any healthy child.
    Mirror(Vec<usize>),
    /// A single-parity RAID-Z: data is striped across `children` with one parity
    /// column per row; a missing or checksum-failing column is reconstructed by
    /// XOR against parity. A column is `None` when its member device was not
    /// provided (a degraded pool — raidz1 tolerates one).
    RaidZ1 {
        /// Member index per raidz column, in column order; `None` = absent.
        children: Vec<Option<usize>>,
        /// The vdev sector shift (raidz geometry is in `1 << ashift` sectors).
        ashift: u8,
    },
}

impl Topology {
    /// Every member index in the topology (present members only, for raidz).
    pub(crate) fn members(&self) -> Vec<usize> {
        match &self.layout {
            Layout::Single(idx) => vec![*idx],
            Layout::Mirror(children) => children.clone(),
            Layout::RaidZ1 { children, .. } => children.iter().flatten().copied().collect(),
        }
    }

    /// Member indices that physically hold a DVA's data, in read-try order
    /// (single + mirror only; raidz takes the dedicated column path).
    fn read_order(&self) -> &[usize] {
        match &self.layout {
            Layout::Single(idx) => core::slice::from_ref(idx),
            Layout::Mirror(children) => children,
            Layout::RaidZ1 { .. } => &[],
        }
    }
}

/// Absolute byte offset on a leaf device for a DVA sector `offset`, or `None` if
/// the shift/add would overflow (a hostile offset).
fn dva_byte_offset(sector_offset: u64) -> Option<u64> {
    // checked_mul (not checked_shl, which only guards the shift amount) so a
    // hostile 63-bit offset is rejected rather than wrapped.
    sector_offset
        .checked_mul(1 << SECTOR_SHIFT)
        .and_then(|b| b.checked_add(LABEL_RESERVE))
}

/// Read, checksum-verify, and decompress one block pointer into its logical
/// bytes. Tries each DVA copy and, for a mirror, each child, returning the first
/// copy whose checksum verifies. An embedded pointer carries its data inline; an
/// encrypted pointer is out of scope.
pub(crate) fn read_block_pointer<R: BlockRead>(
    members: &mut [PoolMember<R>],
    topo: &Topology,
    bp: &BlockPointer,
) -> Result<Vec<u8>> {
    match bp {
        BlockPointer::Embedded(e) => {
            let src = e
                .payload
                .get(..e.physical_size)
                .ok_or(Error::Inconsistent {
                    token: "embedded_short",
                    where_: Location::Mos,
                })?;
            decompress(e.compression, src, e.logical_size)
        }
        BlockPointer::Encrypted(_) => Err(Error::UnsupportedFeature("encryption")),
        BlockPointer::Regular(r) => {
            let lsize = (r.logical_sectors as usize) << SECTOR_SHIFT;
            let psize = (r.physical_sectors as usize) << SECTOR_SHIFT;
            if psize == 0 || psize > crate::compress::MAX_BLOCK_LSIZE {
                return Err(Error::Inconsistent {
                    token: "bp_bad_psize",
                    where_: Location::Mos,
                });
            }
            for dva in r.dvas.iter().flatten() {
                // A gang block's DVA points at a gang header, not the data.
                if dva.is_gang {
                    return Err(Error::Unsupported("gang_block"));
                }
                // The pool has one top-level vdev (import refuses more), so
                // any other vdev id is corrupt.
                if dva.vdev != 0 {
                    return Err(Error::Inconsistent {
                        token: "dva_vdev",
                        where_: Location::Mos,
                    });
                }
            }
            // RAID-Z stripes data across columns — a dedicated assembly path.
            let salt = topo.checksum_salt.as_ref();
            if let Layout::RaidZ1 { children, ashift } = &topo.layout {
                return raidz1_read(members, children, *ashift, salt, r, psize, lsize);
            }
            let mut last = Error::Inconsistent {
                token: "bp_no_readable_copy",
                where_: Location::Mos,
            };
            for dva in r.dvas.iter().flatten() {
                let Some(byte) = dva_byte_offset(dva.offset) else {
                    last = Error::Inconsistent {
                        token: "dva_out_of_range",
                        where_: Location::Mos,
                    };
                    continue;
                };
                for &mi in topo.read_order() {
                    let Some(member) = members.get_mut(mi) else {
                        continue;
                    };
                    let mut raw = vec![0u8; psize];
                    if read_exact(
                        &mut member.reader,
                        byte,
                        &mut raw,
                        u64::from(dva.vdev),
                        "io_block",
                    )
                    .is_err()
                    {
                        last = Error::Io {
                            token: "io_block",
                            vdev: u64::from(dva.vdev),
                            offset: byte,
                        };
                        continue;
                    }
                    match verify_block(
                        r.checksum_type,
                        r.order,
                        &raw,
                        &r.checksum_value,
                        salt,
                        u64::from(dva.vdev),
                        dva.offset,
                    ) {
                        Ok(()) => return decompress(r.compression, &raw, lsize),
                        Err(e) => last = e,
                    }
                }
            }
            Err(last)
        }
    }
}

/// One column of a RAID-Z row map.
struct RaidzCol {
    devidx: usize,
    offset: u64,
    size: usize,
    parity: bool,
}

/// Compute the RAID-Z column layout for a DVA (the `vdev_raidz_map_alloc`
/// geometry): which child holds each data/parity column, at what per-child byte
/// offset and size. `psize` is the *data* size; parity columns are added.
#[expect(
    clippy::many_single_char_names,
    reason = "b/s/f/o/q/r mirror the variable names in ZFS vdev_raidz_map_alloc"
)]
fn raidz_map(
    dva: &Dva,
    ashift: u8,
    dcols: u64,
    nparity: u64,
    psize: usize,
) -> Result<Vec<RaidzCol>> {
    let geom = || Error::Inconsistent {
        token: "raidz_geom",
        where_: Location::Vdev { guid: 0 },
    };
    // ashift is bounded to ZFS's valid range so `>> (ash - 9)` and `>> ash`
    // below cannot reach a >= 64 exponent (panic/wrap on a hostile config).
    if dcols <= nparity || !(9..=ASHIFT_MAX).contains(&ashift) {
        return Err(geom());
    }
    let ash = u32::from(ashift);
    let secsize = 1u64 << ash;
    // The DVA offset is in 512-byte sectors; convert to ashift-sized sectors.
    let b = dva.offset >> (ash - 9);
    // Data sectors, rounded UP: a sub-sector physical block (e.g. 512 B on an
    // ashift=12 vdev) still occupies one whole raidz data sector.
    let s = ((psize as u64) + secsize - 1) >> ash;
    if s == 0 {
        return Err(geom());
    }
    let f = b % dcols;
    // A hostile DVA offset can push the row's byte offset (or the wrapped
    // columns' one sector further) past the end of a u64.
    let o = (b / dcols).checked_mul(secsize).ok_or_else(geom)?;
    let wrapped = o.checked_add(secsize).ok_or_else(geom)?;
    let q = s / (dcols - nparity);
    let r = s - q * (dcols - nparity);
    let bc = if r == 0 { 0 } else { r + nparity };
    let acols = if q == 0 { bc } else { dcols };
    let mut cols = Vec::with_capacity(acols as usize);
    for c in 0..acols {
        let col = f + c;
        let (devidx, coff) = if col >= dcols {
            ((col - dcols) as usize, wrapped)
        } else {
            (col as usize, o)
        };
        let size = if c < bc {
            (q + 1) * secsize
        } else {
            q * secsize
        };
        cols.push(RaidzCol {
            devidx,
            offset: coff,
            size: size as usize,
            parity: c < nparity,
        });
    }
    // Single parity rotates differently in every odd mebibyte of the vdev: The
    // parity column and the first data column trade places. Both always have
    // the same size, so only the location moves. Established by comparing the
    // bytes `zdb -R` returns against the member images (see the vectors in the
    // tests), not from any source.
    if nparity == 1 && dva.offset & ODD_MEBIBYTE_SECTOR_BIT != 0 {
        if let [first, second, ..] = cols.as_mut_slice() {
            core::mem::swap(&mut first.devidx, &mut second.devidx);
            core::mem::swap(&mut first.offset, &mut second.offset);
        }
    }
    Ok(cols)
}

/// Read every raidz column into a per-column buffer; an absent member (`None`
/// index) or a failed read yields `None` for that column.
fn raidz1_read_columns<R: BlockRead>(
    members: &mut [PoolMember<R>],
    children: &[Option<usize>],
    cols: &[RaidzCol],
    vdev: u32,
) -> Vec<Option<Vec<u8>>> {
    cols.iter()
        .map(|col| {
            let mi = (*children.get(col.devidx)?)?;
            let byte = LABEL_RESERVE.checked_add(col.offset)?;
            let member = members.get_mut(mi)?;
            let mut buf = vec![0u8; col.size];
            read_exact(
                &mut member.reader,
                byte,
                &mut buf,
                u64::from(vdev),
                "io_raidz",
            )
            .ok()?;
            Some(buf)
        })
        .collect()
}

/// Concatenate the data columns into the physical block (truncated to `psize`),
/// substituting `replacement` for column `replace_idx` when given. `None` if a
/// needed data column is absent.
fn raidz1_assemble(
    cols: &[RaidzCol],
    colbufs: &[Option<Vec<u8>>],
    psize: usize,
    replace_idx: Option<usize>,
    replacement: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(psize);
    for (i, col) in cols.iter().enumerate() {
        if col.parity {
            continue;
        }
        if Some(i) == replace_idx {
            data.extend_from_slice(replacement?);
        } else {
            data.extend_from_slice(colbufs.get(i)?.as_deref()?);
        }
    }
    if data.len() < psize {
        return None;
    }
    data.truncate(psize);
    Some(data)
}

/// Reconstruct raidz column `target` as parity XOR the other present columns
/// (raidz1: parity is column 0). `None` if parity or another needed column is
/// absent — more than the recoverable one is missing.
fn raidz1_reconstruct(
    cols: &[RaidzCol],
    colbufs: &[Option<Vec<u8>>],
    target: usize,
) -> Option<Vec<u8>> {
    let parity = colbufs.first()?.as_deref()?;
    let size = cols.get(target)?.size;
    let mut rebuilt = vec![0u8; size];
    let n = size.min(parity.len());
    rebuilt[..n].copy_from_slice(&parity[..n]);
    for (i, _col) in cols.iter().enumerate() {
        if i == 0 || i == target {
            continue; // skip parity (the seed) and the column being rebuilt
        }
        let other = colbufs.get(i)?.as_deref()?;
        for (k, b) in other.iter().enumerate().take(size) {
            rebuilt[k] ^= b;
        }
    }
    Some(rebuilt)
}

/// Read a RAID-Z1 block pointer. For each DVA copy: read all columns, try the
/// healthy assembly, and on a missing/checksum-failing column reconstruct each
/// data column from parity in turn until one verifies (raidz1 recovers one).
fn raidz1_read<R: BlockRead>(
    members: &mut [PoolMember<R>],
    children: &[Option<usize>],
    ashift: u8,
    salt: Option<&[u8; 32]>,
    r: &BlockPointerRegular,
    psize: usize,
    lsize: usize,
) -> Result<Vec<u8>> {
    let dcols = children.len() as u64;
    let mut last = Error::Inconsistent {
        token: "raidz_no_copy",
        where_: Location::Vdev { guid: 0 },
    };
    for dva in r.dvas.iter().flatten() {
        let cols = match raidz_map(dva, ashift, dcols, 1, psize) {
            Ok(c) => c,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let colbufs = raidz1_read_columns(members, children, &cols, dva.vdev);
        let verify = |raw: &[u8]| {
            verify_block(
                r.checksum_type,
                r.order,
                raw,
                &r.checksum_value,
                salt,
                u64::from(dva.vdev),
                dva.offset,
            )
            .is_ok()
        };
        // Healthy: every data column present and correct.
        if let Some(raw) = raidz1_assemble(&cols, &colbufs, psize, None, None) {
            if verify(&raw) {
                return decompress(r.compression, &raw, lsize);
            }
        }
        // Degraded: rebuild each data column from parity and re-verify.
        for (i, col) in cols.iter().enumerate() {
            if col.parity {
                continue;
            }
            let Some(rebuilt) = raidz1_reconstruct(&cols, &colbufs, i) else {
                continue;
            };
            if let Some(raw) = raidz1_assemble(&cols, &colbufs, psize, Some(i), Some(&rebuilt)) {
                if verify(&raw) {
                    return decompress(r.compression, &raw, lsize);
                }
            }
        }
        last = Error::ChecksumMismatch {
            vdev: u64::from(dva.vdev),
            offset: dva.offset,
            what: "raidz_unrecoverable",
        };
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synthetic_pool::Image;

    #[test]
    fn dva_offset_maps_past_the_label_reserve() {
        // Sector 0 -> the 4 MiB front reserve.
        assert_eq!(dva_byte_offset(0), Some(LABEL_RESERVE));
        // Sector 1 -> reserve + 512.
        assert_eq!(dva_byte_offset(1), Some(LABEL_RESERVE + 512));
        // A 63-bit offset overflows the << 9 and is refused, not wrapped.
        assert_eq!(dva_byte_offset(1 << 60), None);
    }

    #[test]
    fn read_order_single_and_mirror() {
        let topo = |layout| Topology {
            layout,
            checksum_salt: None,
        };
        assert_eq!(topo(Layout::Single(2)).read_order(), &[2]);
        assert_eq!(topo(Layout::Mirror(vec![1, 3, 5])).read_order(), &[1, 3, 5]);
    }

    #[test]
    fn raidz_map_rejects_hostile_geometry() {
        let dva = Dva {
            allocated: 8,
            offset: 1024,
            is_gang: false,
            vdev: 0,
        };
        // ashift past ASHIFT_MAX (would drive `>> (ash - 9)` toward a >= 64
        // exponent) is refused, not allowed to panic/wrap.
        assert!(raidz_map(&dva, 200, 3, 1, 4096).is_err());
        // Below the 9-bit sector floor.
        assert!(raidz_map(&dva, 8, 3, 1, 4096).is_err());
        // Degenerate width: data columns <= parity columns.
        assert!(raidz_map(&dva, 12, 1, 1, 4096).is_err());
        // A sane raidz1 width yields columns with exactly one parity column.
        let cols = raidz_map(&dva, 12, 3, 1, 4096).unwrap();
        assert_eq!(cols.iter().filter(|c| c.parity).count(), 1);
    }

    type ZdbVector = (u64, usize, (usize, u64), &'static [(usize, u64, usize)]);

    /// RAID-Z1 blocks on a three-member, ashift 12 vdev whose column layout was
    /// read back with `zdb -R` (`tests/vectors/raidz1-zdb-vectors.py` makes them): The DVA's
    /// byte offset, the physical size, the slot the parity column occupies
    /// (member, offset within the member's allocatable space) and each data
    /// column (member, offset, size) in order. Half of them sit in odd
    /// mebibytes, where parity and the first data column trade places.
    #[rustfmt::skip]
    const ZDB_RAIDZ1_VECTORS: &[ZdbVector] = &[
    (0x2000000, 0x1000, (2, 11182080), &[(0, 11186176, 4096)]),
    (0x2042000, 0x2000, (2, 11272192), &[(0, 11276288, 4096), (1, 11276288, 4096)]),
    (0x2084000, 0x3000, (2, 11362304), &[(0, 11366400, 8192), (1, 11366400, 4096)]),
    (0x20c3000, 0x5000, (2, 11448320), &[(0, 11452416, 12288), (1, 11452416, 8192)]),
    (0x2105000, 0x20000, (0, 11542528), &[(2, 11538432, 65536), (1, 11542528, 65536)]),
    (0x2147000, 0x21000, (0, 11632640), &[(2, 11628544, 69632), (1, 11632640, 65536)]),
    (0x2186000, 0x4000, (0, 11718656), &[(2, 11714560, 8192), (1, 11718656, 8192)]),
    (0x2100000, 0x1000, (1, 11534336), &[(0, 11534336, 4096)]),
    (0x2142000, 0x2000, (1, 11624448), &[(0, 11624448, 4096), (2, 11624448, 4096)]),
    (0x2184000, 0x3000, (1, 11714560), &[(0, 11714560, 8192), (2, 11714560, 4096)]),
    (0x21c3000, 0x5000, (1, 11800576), &[(0, 11800576, 12288), (2, 11800576, 8192)]),
    (0x2205000, 0x20000, (0, 11890688), &[(1, 11890688, 65536), (2, 11890688, 65536)]),
    (0x2247000, 0x21000, (0, 11980800), &[(1, 11980800, 69632), (2, 11980800, 65536)]),
    (0x2286000, 0x4000, (0, 12066816), &[(1, 12066816, 8192), (2, 12066816, 8192)]),
    (0x2200000, 0x1000, (1, 11882496), &[(2, 11882496, 4096)]),
    (0x2242000, 0x2000, (1, 11972608), &[(2, 11972608, 4096), (0, 11976704, 4096)]),
    (0x2284000, 0x3000, (1, 12062720), &[(2, 12062720, 8192), (0, 12066816, 4096)]),
    (0x22c3000, 0x5000, (1, 12148736), &[(2, 12148736, 12288), (0, 12152832, 8192)]),
    (0x2305000, 0x20000, (2, 12238848), &[(1, 12238848, 65536), (0, 12242944, 65536)]),
    (0x2347000, 0x21000, (2, 12328960), &[(1, 12328960, 69632), (0, 12333056, 65536)]),
    (0x2386000, 0x4000, (2, 12414976), &[(1, 12414976, 8192), (0, 12419072, 8192)]),
    (0x2300000, 0x1000, (0, 12234752), &[(2, 12230656, 4096)]),
    (0x2342000, 0x2000, (0, 12324864), &[(2, 12320768, 4096), (1, 12324864, 4096)]),
    (0x2384000, 0x3000, (0, 12414976), &[(2, 12410880, 8192), (1, 12414976, 4096)]),
    (0x23c3000, 0x5000, (0, 12500992), &[(2, 12496896, 12288), (1, 12500992, 8192)]),
    (0x2405000, 0x20000, (2, 12587008), &[(0, 12591104, 65536), (1, 12591104, 65536)]),
    (0x2447000, 0x21000, (2, 12677120), &[(0, 12681216, 69632), (1, 12681216, 65536)]),
    (0x2486000, 0x4000, (2, 12763136), &[(0, 12767232, 8192), (1, 12767232, 8192)]),
    ];

    #[test]
    fn raidz_map_refuses_a_row_offset_past_the_end_of_a_u64() {
        // Row byte offset 0xffff_ffff_ffff_f000 is representable, but the
        // columns that wrap to the next row would sit one sector further.
        let hostile = Dva {
            allocated: 8,
            offset: (3 * (1u64 << 55)) - 8,
            is_gang: false,
            vdev: 0,
        };
        assert!(raidz_map(&hostile, 12, 3, 1, 8192).is_err());
        // And past the product itself.
        let huge = Dva {
            offset: (1 << 62) - 1,
            ..hostile
        };
        assert!(raidz_map(&huge, 12, 2, 1, 8192).is_err());
    }

    #[test]
    fn raidz1_read_of_a_hostile_offset_fails_instead_of_panicking() {
        let mut members: Vec<PoolMember<Image>> = (0..3)
            .map(|_| PoolMember {
                reader: Image(vec![0u8; 1 << 20]),
                device_size_bytes: 1 << 20,
            })
            .collect();
        let children = [Some(0), Some(1), Some(2)];
        let mut pointer = regular_pointer(0x2000000, &[0u8; 8192]);
        pointer.dvas[0] = Some(Dva {
            allocated: 8,
            offset: (3 * (1u64 << 55)) - 8,
            is_gang: false,
            vdev: 0,
        });
        let got = raidz1_read(&mut members, &children, 12, None, &pointer, 8192, 8192);
        assert!(got.is_err());
    }

    fn zdb_dva(byte_offset: u64) -> Dva {
        Dva {
            allocated: 0,
            offset: byte_offset >> SECTOR_SHIFT,
            is_gang: false,
            vdev: 0,
        }
    }

    #[test]
    fn raidz1_columns_match_zdb_in_every_mebibyte() {
        for &(dva, psize, parity, data) in ZDB_RAIDZ1_VECTORS {
            let cols = raidz_map(&zdb_dva(dva), 12, 3, 1, psize).unwrap();
            let got_parity: Vec<_> = cols.iter().filter(|c| c.parity).collect();
            assert_eq!(got_parity.len(), 1, "{dva:#x}");
            assert_eq!(
                (got_parity[0].devidx, got_parity[0].offset),
                parity,
                "parity of {dva:#x}"
            );
            let got: Vec<_> = cols
                .iter()
                .filter(|c| !c.parity)
                .map(|c| (c.devidx, c.offset, c.size))
                .collect();
            assert_eq!(got, data, "data of {dva:#x}");
        }
    }

    fn regular_pointer(dva: u64, bytes: &[u8]) -> BlockPointerRegular {
        use crate::{
            checksum::{Checksum, Fletcher4, Fletcher4Implementation},
            phys::{ChecksumType, ChecksumValue, CompressionType, DmuType, EndianOrder},
        };
        let words = Fletcher4::new(Fletcher4Implementation::Generic)
            .unwrap()
            .hash(bytes, EndianOrder::Little)
            .unwrap();
        let sectors = (bytes.len() >> SECTOR_SHIFT) as u32;
        BlockPointerRegular {
            checksum_type: ChecksumType::Fletcher4,
            checksum_value: ChecksumValue { words },
            compression: CompressionType::Off,
            dedup: false,
            dmu: DmuType::None,
            dvas: [Some(zdb_dva(dva)), None, None],
            order: EndianOrder::Little,
            fill_count: 0,
            level: 0,
            logical_birth_txg: 0,
            logical_sectors: sectors,
            physical_birth_txg: 0,
            physical_sectors: sectors,
        }
    }

    /// Lay each vector's block out on three in-memory members exactly where
    /// `zdb` found it, with parity in the one slot left over, then read it back
    /// healthy and with each member missing in turn. The vectors come from
    /// separate queries, so some overlap; each block is cleared after its reads.
    #[test]
    fn raidz1_blocks_read_back_healthy_and_degraded_in_odd_mebibytes() {
        let mut members: Vec<PoolMember<Image>> = (0..3)
            .map(|_| PoolMember {
                reader: Image(vec![0u8; 20 << 20]),
                device_size_bytes: 20 << 20,
            })
            .collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for &(dva, psize, parity, data) in ZDB_RAIDZ1_VECTORS {
            let mut block = Vec::with_capacity(psize);
            let mut xor = vec![0u8; data[0].2];
            let mut written = vec![(parity.0, (LABEL_RESERVE + parity.1) as usize, xor.len())];
            for &(dev, off, size) in data {
                let col: Vec<u8> = (0..size)
                    .map(|_| {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        (seed >> 56) as u8
                    })
                    .collect();
                let start = (LABEL_RESERVE + off) as usize;
                members[dev].reader.0[start..start + size].copy_from_slice(&col);
                written.push((dev, start, size));
                for (x, b) in xor.iter_mut().zip(&col) {
                    *x ^= b;
                }
                block.extend_from_slice(&col);
            }
            assert_eq!(block.len(), psize);
            let start = written[0].1;
            members[parity.0].reader.0[start..start + xor.len()].copy_from_slice(&xor);
            let pointer = regular_pointer(dva, &block);

            for missing in [None, Some(0), Some(1), Some(2)] {
                let children: Vec<Option<usize>> =
                    (0..3).map(|i| (Some(i) != missing).then_some(i)).collect();
                let got = raidz1_read(&mut members, &children, 12, None, &pointer, psize, psize);
                assert_eq!(
                    got.as_deref(),
                    Ok(block.as_slice()),
                    "{dva:#x}, member {missing:?} missing"
                );
            }
            for (dev, start, size) in written {
                members[dev].reader.0[start..start + size].fill(0);
            }
        }
    }

    /// A mirror reads from whichever children are present, and when none of
    /// them holds a block that verifies the error says the checksum failed.
    #[test]
    fn a_mirror_with_a_child_missing_reads_from_the_other_and_fails_by_checksum() {
        let dva = 0x40_0000;
        let block: Vec<u8> = (0..4096u32).map(|i| (i * 7) as u8).collect();
        let pointer = regular_pointer(dva, &block);
        let start = (LABEL_RESERVE + dva) as usize;
        let member = |bytes: &[u8]| {
            let mut image = vec![0u8; 16 << 20];
            image[start..start + bytes.len()].copy_from_slice(bytes);
            PoolMember {
                reader: Image(image),
                device_size_bytes: 16 << 20,
            }
        };
        let topo = |children| Topology {
            layout: Layout::Mirror(children),
            checksum_salt: None,
        };
        let bp = BlockPointer::Regular(pointer);

        let mut members = vec![member(&block)];
        assert_eq!(
            read_block_pointer(&mut members, &topo(vec![0]), &bp),
            Ok(block.clone())
        );

        let mut damaged = block.clone();
        damaged[100] ^= 1;
        let mut members = vec![member(&damaged)];
        assert!(matches!(
            read_block_pointer(&mut members, &topo(vec![0]), &bp),
            Err(Error::ChecksumMismatch { .. })
        ));
    }
}
