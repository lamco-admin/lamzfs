// SPDX-License-Identifier: MIT OR Apache-2.0
//! `Zfs::bootfs` against pools real ZFS wrote. The installer fixtures were made
//! without a `bootfs` property, so each must report `None` (which walks the real
//! object directory and `pool_props`). A fixture whose manifest entry carries a
//! `bootfs` path (the pools `tests/make-real-pools.sh` builds) must report that
//! path, and it must be one of the pool's datasets.

use std::io::Read as _;

use lamzfs::{BlockRead, PoolMember, Zfs};
use serde_json::Value;

struct Mem(Vec<u8>);

impl BlockRead for Mem {
    type Error = ();
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), ()> {
        let off = usize::try_from(off).map_err(|_| ())?;
        let end = off.checked_add(buf.len()).ok_or(())?;
        buf.copy_from_slice(self.0.get(off..end).ok_or(())?);
        Ok(())
    }
}

fn fixtures_dir() -> String {
    format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"))
}

fn manifest(file: &str) -> Vec<Value> {
    let s = std::fs::read_to_string(format!("{}/{file}", fixtures_dir())).expect("manifest");
    let all: Value = serde_json::from_str(&s).expect("parse manifest");
    all["fixtures"].as_array().unwrap().clone()
}

fn import(fx: &Value) -> Zfs<Mem> {
    let members = fx["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let raw = std::fs::read(format!("{}/{}", fixtures_dir(), m.as_str().unwrap())).unwrap();
            let mut dec = ruzstd::decoding::StreamingDecoder::new(raw.as_slice()).unwrap();
            let mut img = Vec::new();
            dec.read_to_end(&mut img).unwrap();
            let device_size_bytes = img.len() as u64;
            PoolMember {
                reader: Mem(img),
                device_size_bytes,
            }
        })
        .collect();
    Zfs::import(members).unwrap_or_else(|e| panic!("import {}: {e:?}", fx["name"]))
}

#[test]
fn pools_made_without_a_bootfs_report_none() {
    for fx in manifest("INSTALLER-MANIFEST.json") {
        let Some(name) = fx["name"].as_str() else {
            continue;
        };
        if !["proxmox_rpool", "ubuntu_rpool", "ubuntu_bpool"].contains(&name) {
            continue;
        }
        assert_eq!(import(&fx).bootfs().unwrap(), None, "{name}");
    }
}

#[test]
fn a_manifest_bootfs_is_the_path_reported_and_a_listed_dataset() {
    for fx in manifest("INSTALLER-MANIFEST.json")
        .into_iter()
        .chain(manifest("MANIFEST.json"))
    {
        let Some(want) = fx["bootfs"].as_str() else {
            continue;
        };
        let want: Vec<String> = want
            .split('/')
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect();
        let mut zfs = import(&fx);
        assert_eq!(
            zfs.bootfs().unwrap().as_deref(),
            Some(want.as_slice()),
            "{}",
            fx["name"]
        );
        assert!(zfs.datasets().unwrap().contains(&want), "{}", fx["name"]);
    }
}
