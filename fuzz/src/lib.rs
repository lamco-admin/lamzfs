// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sparse pool images for the fuzz targets.
//!
//! A real pool is 128 to 256 MiB but only 2 to 5 MiB of it is non-zero (the four
//! labels and the metadata and data that were written), and copying a whole
//! image for every input would make fuzzing far too slow. An input is instead a
//! size class followed by blocks, each a 4-byte block index and 4 KiB of data;
//! the rest of the device reads as zeros. `seed-corpus.sh` builds such inputs
//! from the test fixtures.

use std::collections::BTreeMap;

use lamzfs::BlockRead;

const BLOCK: usize = 4096;
const MIB: u64 = 1 << 20;
// The sizes the fixtures use, so the labels at the end of the device land where
// ZFS puts them.
const SIZES_MIB: [u64; 4] = [128, 192, 256, 64];

pub struct SparseDevice {
    size: u64,
    blocks: BTreeMap<u64, [u8; BLOCK]>,
}

impl SparseDevice {
    pub fn parse(input: &[u8]) -> Option<Self> {
        let (&class, rest) = input.split_first()?;
        let size = SIZES_MIB[usize::from(class) % SIZES_MIB.len()] * MIB;
        let block_count = size / BLOCK as u64;
        let blocks = rest
            .chunks_exact(4 + BLOCK)
            .filter_map(|chunk| {
                let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let data = <[u8; BLOCK]>::try_from(&chunk[4..]).ok()?;
                // Reduced into the device, so a mutated index still lands on it.
                Some((u64::from(index) % block_count, data))
            })
            .collect();
        Some(Self { size, blocks })
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

impl BlockRead for SparseDevice {
    type Error = ();

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ()> {
        let end = offset.checked_add(buf.len() as u64).ok_or(())?;
        if end > self.size {
            return Err(());
        }
        buf.fill(0);
        if buf.is_empty() {
            return Ok(());
        }
        let first = offset / BLOCK as u64;
        let last = (end - 1) / BLOCK as u64;
        for (&index, block) in self.blocks.range(first..=last) {
            let block_start = index * BLOCK as u64;
            let from = offset.max(block_start);
            let to = end.min(block_start + BLOCK as u64);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&block[(from - block_start) as usize..(to - block_start) as usize]);
        }
        Ok(())
    }
}
