// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tree-walk fuzzing: import a single-member pool, list the root dataset's
//! filesystem, read every small regular file, and try each entry name as both a
//! nested dataset (the DSL walk) and a file path (the resolve + SA-size + block
//! read + decompression path). A global budget bounds the work so a malicious
//! ZAP or dnode tree cannot turn one input into unbounded effort.
//!
//! The input is a sparse image (see `src/lib.rs`), seeded from real pools by
//! `fuzz/seed-corpus.sh`.
#![no_main]

use libfuzzer_sys::fuzz_target;

use lamzfs::{EntryKind, PoolMember, Zfs};
use lamzfs_fuzz::SparseDevice;

fuzz_target!(|data: &[u8]| {
    let Some(device) = SparseDevice::parse(data) else {
        return;
    };
    let device_size_bytes = device.size();
    let Ok(mut zfs) = Zfs::import(vec![PoolMember::new(device, device_size_bytes)]) else {
        return;
    };

    // Enumerate datasets (bounded DSL walk), then exercise a few.
    if let Ok(datasets) = zfs.datasets() {
        for ds in datasets.iter().take(8) {
            let ds_ref: Vec<&str> = ds.iter().map(String::as_str).collect();
            let _ = zfs.read_dir(&ds_ref, &[]);
        }
    }
    let _ = zfs.child_datasets(&[]);
    // The boot dataset's path, rebuilt from the pool properties and the DSL
    // directories above it.
    let _ = zfs.bootfs();

    // The root dataset's ZPL root directory.
    let Ok(entries) = zfs.read_dir(&[], &[]) else {
        return;
    };

    let mut budget = 2048u32;
    for e in entries.iter().take(512) {
        if budget == 0 {
            break;
        }
        budget -= 1;
        // The raw methods take the name as stored, valid UTF-8 or not.
        let name = e.name_bytes();
        let _ = zfs.stat_raw(&[], &[name]);
        if let Some(text) = e.name() {
            let _ = zfs.exists(&[], &[text]);
        }
        match e.kind {
            // Read the file: full and a window (resolve + size + block read +
            // decompress, plus the read_at offset/clamp arithmetic).
            EntryKind::Regular | EntryKind::Symlink | EntryKind::Other => {
                let _ = zfs.read_raw(&[], &[name]);
                let _ = zfs.read_at_raw(&[], &[name], 1, 64);
            }
            EntryKind::Directory => {
                // Nested listing within the root dataset (resolve + list_dir).
                let _ = zfs.read_dir_raw(&[], &[name]);
                // The name is also a plausible child *dataset* — exercise the
                // DSL directory walk.
                if let Some(text) = e.name() {
                    let _ = zfs.read_dir(&[text], &[]);
                }
            }
        }
    }
});
