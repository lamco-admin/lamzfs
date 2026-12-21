// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pools real ZFS wrote for the cases the synthetic tests stand in for:
//! RAID-Z1 with multi-MiB files, symlinks in a spill block, a pre-SA dataset,
//! hundreds of datasets with `bootfs`, a directory that lost leaves, dedup.
//! `tests/make-real-pools.sh` builds them and writes
//! `tests/fixtures/REAL-MANIFEST.json`; until that exists the test passes
//! and says it skipped. The same checks run on the installer fixtures as a
//! self-test, so the harness is known to work before the first real pool.
//!
//! Manifest fields (all optional but `name` and `members`): `dataset` (default
//! dataset path), `files` (`path`, `sha256`, optional `dataset`), `links`
//! (`path`, `target_hex`, optional `dataset`), `bootfs`, `min_datasets`,
//! `dir_listing` (`dir`, `names`), `pre_sa` (regular files must fail with the
//! typed `sa_layout` error), and `degraded` (repeat the file checks with each
//! member of a RAID-Z1 left out).

use std::io::Read as _;

use lamzfs::{BlockRead, Error, PoolMember, Zfs};
use serde_json::Value;
use sha2::{Digest, Sha256};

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

fn manifest(file: &str) -> Option<Vec<Value>> {
    let s = std::fs::read_to_string(format!("{}/{file}", fixtures_dir())).ok()?;
    let all: Value = serde_json::from_str(&s).expect("parse manifest");
    Some(all["fixtures"].as_array().expect("fixtures").clone())
}

fn images(fx: &Value) -> Vec<Vec<u8>> {
    fx["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let raw = std::fs::read(format!("{}/{}", fixtures_dir(), m.as_str().unwrap())).unwrap();
            let mut dec = ruzstd::decoding::StreamingDecoder::new(raw.as_slice()).unwrap();
            let mut img = Vec::new();
            dec.read_to_end(&mut img).unwrap();
            img
        })
        .collect()
}

fn import(images: &[Vec<u8>], skip: Option<usize>) -> Zfs<Mem> {
    let members = images
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != skip)
        .map(|(_, img)| PoolMember {
            reader: Mem(img.clone()),
            device_size_bytes: img.len() as u64,
        })
        .collect();
    Zfs::import(members).unwrap_or_else(|e| panic!("import (without {skip:?}): {e:?}"))
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|c| !c.is_empty()).collect()
}

fn dataset_of<'a>(fx: &'a Value, item: &'a Value) -> Vec<&'a str> {
    components(
        item["dataset"]
            .as_str()
            .or(fx["dataset"].as_str())
            .unwrap_or(""),
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn check_files(zfs: &mut Zfs<Mem>, fx: &Value, label: &str) {
    for file in fx["files"].as_array().into_iter().flatten() {
        let ds = dataset_of(fx, file);
        let path = components(file["path"].as_str().unwrap());
        let got = zfs.read(&ds, &path);
        if fx["pre_sa"].as_bool() == Some(true) {
            assert!(
                matches!(got, Err(Error::UnsupportedFeature("sa_layout"))),
                "{} {label} {path:?}: {:?}",
                fx["name"],
                got.map(|v| v.len())
            );
            continue;
        }
        let data = got.unwrap_or_else(|e| panic!("{} {label} {path:?}: {e:?}", fx["name"]));
        assert_eq!(
            hex(&Sha256::digest(&data)),
            file["sha256"].as_str().unwrap(),
            "{} {label} {path:?}",
            fx["name"]
        );
    }
}

fn check(fx: &Value) {
    let images = images(fx);
    let mut zfs = import(&images, None);
    let name = fx["name"].as_str().unwrap();
    check_files(&mut zfs, fx, "healthy");

    for link in fx["links"].as_array().into_iter().flatten() {
        let ds = dataset_of(fx, link);
        let path = components(link["path"].as_str().unwrap());
        let target = zfs
            .read_link(&ds, &path)
            .unwrap_or_else(|e| panic!("{name} {path:?}: {e:?}"));
        assert_eq!(
            hex(&target),
            link["target_hex"].as_str().unwrap(),
            "{name} {path:?}"
        );
    }

    if let Some(want) = fx["bootfs"].as_str() {
        let want: Vec<String> = components(want).into_iter().map(String::from).collect();
        assert_eq!(
            zfs.bootfs().unwrap().as_deref(),
            Some(want.as_slice()),
            "{name}"
        );
        assert!(
            zfs.datasets().unwrap().contains(&want),
            "{name}: bootfs isn't listed"
        );
    }
    if let Some(min) = fx["min_datasets"].as_u64() {
        let listed = zfs.datasets().unwrap().len() as u64;
        assert!(
            listed >= min,
            "{name}: {listed} datasets listed, {min} made"
        );
    }
    if let Some(listing) = fx["dir_listing"].as_object() {
        let ds = dataset_of(fx, &Value::Null);
        let dir = components(listing["dir"].as_str().unwrap());
        let mut got: Vec<String> = zfs
            .read_dir(&ds, &dir)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        got.sort();
        let mut want: Vec<String> = listing["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap().to_string())
            .collect();
        want.sort();
        assert_eq!(got.len(), want.len(), "{name}: entry count");
        assert_eq!(got, want, "{name}: entries");
    }
    if fx["degraded"].as_bool() == Some(true) {
        for missing in 0..images.len() {
            let mut zfs = import(&images, Some(missing));
            check_files(&mut zfs, fx, &format!("member {missing} missing"));
        }
    }
}

#[test]
fn real_zfs_pools_read_back_as_the_kernel_wrote_them() {
    let Some(fixtures) = manifest("REAL-MANIFEST.json") else {
        eprintln!("skipped: tests/fixtures/REAL-MANIFEST.json doesn't exist yet (run tests/make-real-pools.sh)");
        return;
    };
    assert_ne!(fixtures.len(), 0);
    for fx in &fixtures {
        check(fx);
    }
}

/// The harness on pools that exist today: Every readable installer fixture's
/// files hash to what the kernel wrote.
#[test]
fn the_harness_reads_the_installer_fixtures() {
    let fixtures = manifest("INSTALLER-MANIFEST.json").unwrap();
    let mut checked = 0;
    for fx in fixtures.iter().filter(|f| f["expect"] == "read") {
        check(fx);
        checked += 1;
    }
    assert!(checked >= 3);
}
