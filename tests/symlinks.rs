// SPDX-License-Identifier: MIT OR Apache-2.0
//! Symlink targets read from the fixture pools. The kernel created every pool,
//! and its staging scripts made one link in each (`tests/fixtures/regen.sh` and
//! `regen-installer.sh`: `ln -s vmlinuz-<version> $root/vmlinuz`), so the
//! expected target is what those scripts wrote and not anything lamzfs decoded.

use std::io::Read as _;

use lamzfs::{BlockRead, EntryKind, Error, PoolMember, Zfs, MAX_SYMLINK_BYTES};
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

/// Every readable fixture with the link target its staging script created.
fn readable_fixtures() -> Vec<(Value, &'static str)> {
    let mut out = Vec::new();
    for (manifest, target) in [
        ("MANIFEST.json", "vmlinuz-6.1.0-test"),
        ("INSTALLER-MANIFEST.json", "vmlinuz-6.12.0-test"),
    ] {
        let text = std::fs::read_to_string(format!("{}/{manifest}", fixtures_dir())).unwrap();
        let all: Value = serde_json::from_str(&text).unwrap();
        for fx in all["fixtures"].as_array().unwrap() {
            let refused = fx["expect"]
                .as_str()
                .is_some_and(|e| e.starts_with("refuse"));
            if !refused {
                out.push((fx.clone(), target));
            }
        }
    }
    out
}

fn image(name: &str) -> Vec<u8> {
    let raw = std::fs::read(format!("{}/{}", fixtures_dir(), name)).unwrap();
    let mut dec = ruzstd::decoding::StreamingDecoder::new(raw.as_slice()).unwrap();
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

fn import(fx: &Value) -> Zfs<Mem> {
    let members = fx["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let img = image(m.as_str().unwrap());
            let device_size_bytes = img.len() as u64;
            PoolMember {
                reader: Mem(img),
                device_size_bytes,
            }
        })
        .collect();
    Zfs::import(members).unwrap_or_else(|e| panic!("import {}: {e:?}", fx["name"]))
}

fn dataset(fx: &Value) -> Vec<&str> {
    // The plain manifest names the dataset with the pool in front; the installer
    // manifest doesn't. The API takes the components below the pool root.
    let parts: Vec<&str> = fx["dataset"].as_str().unwrap().split('/').collect();
    match parts.split_first() {
        Some((pool, rest)) if *pool == fx["pool"].as_str().unwrap() => rest.to_vec(),
        _ => parts,
    }
}

#[test]
fn every_fixture_link_reads_back_its_target() {
    for (fx, want) in readable_fixtures() {
        let name = fx["name"].as_str().unwrap();
        let mut zfs = import(&fx);
        let ds = dataset(&fx);
        // The boot files sit at the dataset root, except in the Ubuntu root
        // pool, where they're under /boot.
        let first = fx["files"][0]["path"].as_str().unwrap();
        let mut dir: Vec<&str> = first.split('/').filter(|c| !c.is_empty()).collect();
        dir.pop();
        let link: Vec<&str> = dir.iter().copied().chain(["vmlinuz"]).collect();
        let sibling: Vec<&str> = dir.iter().copied().chain([want]).collect();
        let links: Vec<String> = zfs
            .read_dir(&ds, &dir)
            .unwrap_or_else(|e| panic!("{name}: list: {e:?}"))
            .into_iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .map(|e| e.name)
            .collect();
        assert_eq!(links, ["vmlinuz"], "{name}: the symlinks in the root");
        let target = zfs
            .read_link(&ds, &link)
            .unwrap_or_else(|e| panic!("{name}: read_link: {e:?}"));
        assert_eq!(target, want.as_bytes(), "{name}: target");
        assert!(target.len() <= MAX_SYMLINK_BYTES);
        // The target names a sibling file that exists.
        assert!(zfs.exists(&ds, &sibling).unwrap(), "{name}: {want} exists");
    }
}

#[test]
fn a_path_that_is_not_a_link_is_refused() {
    let (fx, want) = readable_fixtures().remove(0);
    let mut zfs = import(&fx);
    let ds = dataset(&fx);
    assert_eq!(zfs.read_link(&ds, &[want]), Err(Error::NotASymlink));
    assert_eq!(zfs.read_link(&ds, &["loader"]), Err(Error::NotASymlink));
    assert_eq!(zfs.read_link(&ds, &[]), Err(Error::NotASymlink));
    assert!(matches!(
        zfs.read_link(&ds, &["no-such-link"]),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn a_link_is_not_a_regular_file() {
    let (fx, _) = readable_fixtures().remove(0);
    let mut zfs = import(&fx);
    let ds = dataset(&fx);
    assert_eq!(zfs.read(&ds, &["vmlinuz"]), Err(Error::NotARegularFile));
}
