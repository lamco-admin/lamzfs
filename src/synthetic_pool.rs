// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-memory pools for unit tests: One vdev holding blocks written with the
//! checksum and compression off, so a test can lay out exactly the metadata it
//! wants (a short ZAP, a hole between leaves, a leaf referenced many times)
//! without a ZFS to produce it.

use alloc::{vec, vec::Vec};

use crate::{
    block_read::{BlockRead, PoolMember},
    file::with_decoder,
    phys::{Dnode, EndianOrder},
    vdev::{Layout, Topology, LABEL_RESERVE},
};

pub(crate) struct Image(pub Vec<u8>);

impl BlockRead for Image {
    type Error = ();

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
        let start = usize::try_from(offset).map_err(|_| ())?;
        let src = self.0.get(start..start + buf.len()).ok_or(())?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

pub(crate) struct SyntheticPool {
    image: Vec<u8>,
    next: u64,
}

fn words(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

impl SyntheticPool {
    pub(crate) fn new() -> Self {
        Self {
            image: Vec::new(),
            next: 0,
        }
    }

    /// Write `data` (padded to whole sectors) and return its 128-byte block
    /// pointer.
    pub(crate) fn block_pointer(&mut self, data: &[u8], dmu: u64, level: u64) -> Vec<u8> {
        let sectors = data.len().div_ceil(512) as u64;
        let at = self.next;
        let start = (LABEL_RESERVE + at) as usize;
        let end = start + (sectors as usize) * 512;
        if self.image.len() < end {
            self.image.resize(end, 0);
        }
        self.image[start..start + data.len()].copy_from_slice(data);
        self.next += (sectors * 512 + 4095) & !4095;
        // Little-endian, checksum off, compression off.
        let prop = (sectors - 1)
            | ((sectors - 1) << 16)
            | (2 << 32)
            | (2 << 40)
            | (dmu << 48)
            | (level << 56)
            | (1 << 63);
        let mut bp = words(&[sectors, at >> 9]);
        bp.extend([0u8; 32]);
        bp.extend(words(&[prop]));
        bp.extend([0u8; 16]);
        bp.extend(words(&[5, 5, 1]));
        bp.extend([0u8; 32]);
        bp
    }

    /// A block pointer that carries `payload` inline and declares `lsize` bytes
    /// of logical data (uncompressed, so `lsize` should equal the payload's
    /// length).
    pub(crate) fn embedded_pointer(payload: &[u8], dmu: u64, lsize: usize) -> Vec<u8> {
        let mut p = payload.to_vec();
        p.resize(112, 0);
        let prop = (lsize as u64 - 1)
            | ((payload.len() as u64 - 1) << 25)
            | (2 << 32)
            | (1 << 39)
            | (dmu << 48)
            | (1 << 63);
        let mut bp = p[..48].to_vec();
        bp.extend(words(&[prop]));
        bp.extend(&p[48..72]);
        bp.extend(words(&[5]));
        bp.extend(&p[72..]);
        bp
    }

    pub(crate) fn single_vdev(self) -> (Vec<PoolMember<Image>>, Topology) {
        let len = self.image.len() as u64;
        (
            vec![PoolMember {
                reader: Image(self.image),
                device_size_bytes: len,
            }],
            Topology {
                layout: Layout::Single(0),
                checksum_salt: None,
            },
        )
    }
}

/// The 512 bytes of a dnode of type `dmu` holding `pointers` (a missing one is
/// a hole) and `bonus` of type `bonus_type`.
pub(crate) fn dnode_bytes(
    dmu: u8,
    pointers: &[Vec<u8>],
    levels: u8,
    indirect_shift: u8,
    block_sectors: u16,
    max_block_id: u64,
    bonus: (u8, &[u8]),
) -> Vec<u8> {
    let mut d = vec![0u8; 512];
    d[0] = dmu;
    d[1] = indirect_shift;
    d[2] = levels;
    d[3] = pointers.len().max(1) as u8;
    d[4] = bonus.0;
    d[8..10].copy_from_slice(&block_sectors.to_le_bytes());
    d[10..12].copy_from_slice(&(bonus.1.len() as u16).to_le_bytes());
    d[16..24].copy_from_slice(&max_block_id.to_le_bytes());
    for (i, bp) in pointers.iter().enumerate() {
        d[64 + i * 128..64 + (i + 1) * 128].copy_from_slice(bp);
    }
    let bonus_at = 64 + usize::from(d[3]) * 128;
    d[bonus_at..bonus_at + bonus.1.len()].copy_from_slice(bonus.1);
    d
}

/// A dnode of type `dmu` holding `pointers` (a missing one is a hole).
pub(crate) fn dnode(
    dmu: u8,
    pointers: &[Vec<u8>],
    levels: u8,
    indirect_shift: u8,
    block_sectors: u16,
    max_block_id: u64,
) -> Dnode {
    let d = dnode_bytes(
        dmu,
        pointers,
        levels,
        indirect_shift,
        block_sectors,
        max_block_id,
        (0, &[]),
    );
    with_decoder(&d, EndianOrder::Little, Dnode::from_decoder)
        .unwrap()
        .unwrap()
}

/// A micro-ZAP block of `(name, value)` entries, in whole sectors.
pub(crate) fn micro_zap(entries: &[(&str, u64)]) -> Vec<u8> {
    let raw: Vec<(&[u8], u64)> = entries
        .iter()
        .map(|(name, value)| (name.as_bytes(), *value))
        .collect();
    micro_zap_bytes(&raw)
}

/// A micro-ZAP block whose names are arbitrary bytes (at most 49).
pub(crate) fn micro_zap_bytes(entries: &[(&[u8], u64)]) -> Vec<u8> {
    let mut block = words(&[0x8000_0000_0000_0003, 1, 0, 0, 0, 0, 0, 0]);
    for (name, value) in entries {
        let mut entry = words(&[*value]);
        entry.extend([0u8; 6]);
        let mut padded = name.to_vec();
        padded.resize(50, 0);
        entry.extend(padded);
        block.extend(entry);
    }
    block.resize(block.len().next_multiple_of(512), 0);
    block
}
