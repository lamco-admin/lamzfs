// SPDX-License-Identifier: MIT OR Apache-2.0
//! Symlink fuzzing: import a single-member pool, find every symlink in every
//! dataset's root directory (and one directory level below it), and read its
//! target. That drives the system-attribute registry and layout walk, the bonus
//! and spill buffer parse, and the legacy znode path, on pools whose registry
//! ZAPs, layouts, headers and lengths are all attacker-controlled. Names that
//! aren't symlinks are read too, to reach the not-a-link refusals.
//!
//! The input is a sparse image (see `src/lib.rs`), seeded from real pools by
//! `fuzz/seed-corpus.sh`.
#![no_main]

use libfuzzer_sys::fuzz_target;

use lamzfs::{EntryKind, PoolMember, Zfs, MAX_SYMLINK_BYTES};
use lamzfs_fuzz::SparseDevice;

fuzz_target!(|data: &[u8]| {
    let Some(device) = SparseDevice::parse(data) else {
        return;
    };
    let device_size_bytes = device.size();
    let Ok(mut zfs) = Zfs::import(vec![PoolMember {
        reader: device,
        device_size_bytes,
    }]) else {
        return;
    };
    let Ok(datasets) = zfs.datasets() else {
        return;
    };

    let mut budget = 1024u32;
    for ds in datasets.iter().take(8) {
        let ds: Vec<&str> = ds.iter().map(String::as_str).collect();
        let Ok(entries) = zfs.read_dir(&ds, &[]) else {
            continue;
        };
        for entry in entries.iter().take(256) {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let name = entry.name.as_str();
            match entry.kind {
                EntryKind::Directory => {
                    let Ok(inner) = zfs.read_dir(&ds, &[name]) else {
                        continue;
                    };
                    for child in inner.iter().take(64) {
                        if child.kind == EntryKind::Symlink {
                            check(zfs.read_link(&ds, &[name, child.name.as_str()]));
                        }
                    }
                }
                _ => check(zfs.read_link(&ds, &[name])),
            }
        }
    }
});

fn check(target: Result<Vec<u8>, lamzfs::Error>) {
    if let Ok(bytes) = target {
        assert!(bytes.len() <= MAX_SYMLINK_BYTES);
    }
}
