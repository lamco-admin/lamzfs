// SPDX-License-Identifier: MIT OR Apache-2.0
//! Import fuzzing: arbitrary bytes as a single member device through
//! `Zfs::import` — the vdev label parse, the config nvlist (XDR) decode, the
//! uberblock-array scan + checksum, and the MOS-rooting block-pointer read.
//! Import must reject or accept without ever panicking, over-reading, or
//! looping unboundedly.
//!
//! The input is a sparse image (see `src/lib.rs`), seeded from real pools by
//! `fuzz/seed-corpus.sh`: random bytes almost never satisfy the label magic +
//! nvlist + uberblock checksum, so the mutator needs a valid base to reach the
//! config and MOS decode.
#![no_main]

use libfuzzer_sys::fuzz_target;

use lamzfs::{PoolMember, Zfs};
use lamzfs_fuzz::SparseDevice;

fuzz_target!(|data: &[u8]| {
    let Some(device) = SparseDevice::parse(data) else {
        return;
    };
    let device_size_bytes = device.size();
    let members = vec![PoolMember {
        reader: device,
        device_size_bytes,
    }];
    let _ = Zfs::import(members);
});
