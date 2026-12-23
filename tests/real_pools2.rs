// SPDX-License-Identifier: MIT OR Apache-2.0
//! The second batch of real OpenZFS 2.3.9 pools: 49 pools, each opened with
//! every member image, walked end to end, and compared with the tree the
//! kernel wrote (`transcripts/contents.tsv`).
//!
//! The images are large, so they aren't committed. Point `LAMZFS_POOLS2` at the
//! batch's `out/` directory (one directory per pool, each with `pool.json`,
//! `images/*.img.zst` and `transcripts/`); the test skips with a message when it
//! is unset. Images are decompressed (sparse) into `LAMZFS_POOLS2_RAW`
//! (default: `raw/` beside `out/`) and deleted after each pool unless
//! `LAMZFS_POOLS2_KEEP=1`. `LAMZFS_POOLS2_ONLY=a,b` limits the run to pool
//! names containing one of the fragments.
//!
//! Per pool and per member subset the report says whether the pool opened or
//! which typed error refused it, how many files matched byte for byte (size and
//! SHA-256 read through `read_at`), how many symlinks and names matched, what
//! was missing, what was extra, and the time. A pool may be refused, or have
//! single files refused, with a typed error that `EXPECTED` lists with its
//! reason. Wrong bytes, a wrong size, a wrong name, a panic, or an outcome
//! `EXPECTED` doesn't list fails the test.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write as _,
    fs::File,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::FileExt as _,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    time::Instant,
};

use lamzfs::{BlockRead, EntryKind, Error, PoolMember, Zfs};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CHUNK: usize = 4 << 20;

/// A member image, or the ZFS partition inside a GPT image.
struct Device {
    file: File,
    base: u64,
}

impl BlockRead for Device {
    type Error = std::io::Error;
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), std::io::Error> {
        self.file.read_exact_at(buf, self.base + off)
    }
}

/// What a variant of one pool is expected to do. `Reads` means the pool opens
/// and every expected file, link and name matches with no extras. `Refused`
/// means the import fails with one of the tokens. `Partial` means it opens and
/// matches except that reading the listed files fails with one of the typed
/// tokens.
enum Expect {
    Reads,
    Refused(&'static [&'static str]),
    Partial(&'static [&'static str]),
    /// Opens and every file reads, but the dataset list stops at
    /// `MAX_DATASETS` and `bootfs()` is deeper than `MAX_DATASET_DEPTH`.
    DatasetCaps,
}

/// Pools whose "all members" variant isn't plain `Reads`, with the audit's
/// reason. A pool not listed here must read exactly.
fn expected(pool: &str) -> Expect {
    match pool {
        // Audit V9: RAID-Z2 and Z3 are refused by name.
        "real_raidz2_w4" | "real_raidz2_w6" | "real_raidz3_w5" => {
            Expect::Refused(&["topo_raidz_multiparity"])
        }
        // Audit V6 and V7: a stripe, RAID10, and special and dedup vdevs are
        // refused by name (decision 7: defer). `real_roles_all` has a log vdev
        // too, but its special vdev still refuses it. A pool whose only extra
        // top-level vdev is a log vdev (`real_roles_log`) reads: V8, decision 7.
        "real_top_stripe" | "real_top_raid10" | "real_roles_special" | "real_roles_dedup"
        | "real_roles_all" => Expect::Refused(&["topo_multi_toplevel"]),
        // Audit F3 and F4: dRAID and a removed top-level vdev are refused by
        // the feature that names them.
        "real_top_draid" => Expect::Refused(&["draid", "topo_draid"]),
        "real_top_removed" => Expect::Refused(&["device_removal"]),
        // Audit B2: a gang block is refused for that one file, typed.
        "real_gang_single" | "real_gang_mirror" | "real_gang_raidz1" => {
            Expect::Partial(&["gang_block"])
        }
        // Audit F5: `dynamic_gang_header` (OpenZFS 2.4) is refused by name.
        "real_zfs24_gang" => Expect::Refused(&["dynamic_gang_header"]),
        // OpenZFS master pools: The feature in the label names the refusal.
        "real_master_tinyzap" => Expect::Refused(&["tinyzap"]),
        "real_master_anymirror1" | "real_master_anymirror2" | "real_master_anymirror_attached" => {
            Expect::Refused(&["anyraid"])
        }
        // Both `draid` and `draid_failure_domains` are active; the more
        // specific one names the refusal.
        "real_master_draid_fd" | "real_master_draid_fgroup" => {
            Expect::Refused(&["draid_failure_domains"])
        }
        // Audit E3: 8,192 datasets and 16 levels.
        "real_many_deep" => Expect::DatasetCaps,
        _ => Expect::Reads,
    }
}

/// What a run with only some of a pool's members must do, for the pools whose
/// tree has a `replacing` or `spare` node. `Err` is the refusal token. The
/// reasons are in each pool's transcripts: the old child of a `replacing` node
/// holds every block, the new child (`resilver_txg` in its label) may not, and
/// the original of a `spare` node carries `offline: 1` and a `DTL`, so nothing
/// in the labels says the spare finished filling.
fn variant_expectation(pool: &str, keep: &[usize]) -> Option<Result<(), &'static str>> {
    let has = |i: usize| keep.contains(&i);
    match pool {
        // Members: 0 mirror child, 1 old, 2 new.
        "real_mirror_replacing" => Some(if has(0) || has(1) {
            Ok(())
        } else {
            Err("topo_replace_incomplete")
        }),
        // Members: 0 mirror child, 1 original (offline, so its own label is
        // from txg 4 and names a plain mirror), 2 spare.
        "real_mirror_spare_inuse" => Some(if has(0) || (has(1) && !has(2)) {
            Ok(())
        } else {
            Err("topo_replace_incomplete")
        }),
        // Members: 0 mirror child, 1 replacement, 2 the detached old disk. Its
        // last label (state 0, txg 0) still shows the `replacing` node, with a
        // `DTL` on itself and no `resilver_txg` on the new disk, so nothing in
        // it proves the old disk holds the pool's current blocks.
        "real_mirror_replaced" => Some(if has(0) || has(1) {
            Ok(())
        } else {
            Err("topo_replace_incomplete")
        }),
        // Members: 0 and 1 columns, 2 old, 3 new.
        "real_raidz1_replacing" => {
            let missing = [0, 1, 2].iter().filter(|i| !has(**i)).count();
            Some(if missing <= 1 {
                Ok(())
            } else if has(3) && !has(2) && missing == 2 {
                Err("topo_replace_incomplete")
            } else {
                Err("topo_raidz_degraded")
            })
        }
        _ => None,
    }
}

#[derive(Default)]
struct Report {
    open: Option<String>,
    files_ok: usize,
    files_wrong: Vec<String>,
    files_missing: Vec<String>,
    files_refused: BTreeMap<String, Vec<String>>,
    links_ok: usize,
    listed_only: usize,
    stats_ok: usize,
    links_wrong: Vec<String>,
    links_missing: Vec<String>,
    links_refused: BTreeMap<String, Vec<String>>,
    extras: Vec<String>,
    dataset_notes: Vec<String>,
    bootfs_note: Option<String>,
    /// Behavior the caps in `lamzfs` define (`MAX_DATASETS`, `MAX_DATASET_DEPTH`).
    capped: Vec<String>,
    /// `peek_pool_id` named another pool than the image holds.
    peek_wrong: Vec<String>,
    /// `peek_pool_id` refused a member (a spare or cache device, a stale one).
    peek_refused: Vec<String>,
    panic: Option<String>,
    secs: f64,
}

impl Report {
    fn wrong(&self) -> bool {
        !self.files_wrong.is_empty()
            || !self.links_wrong.is_empty()
            || !self.peek_wrong.is_empty()
            || self.panic.is_some()
    }

    fn clean(&self) -> bool {
        self.open.is_none()
            && self.panic.is_none()
            && self.files_wrong.is_empty()
            && self.files_missing.is_empty()
            && self.files_refused.is_empty()
            && self.links_wrong.is_empty()
            && self.links_missing.is_empty()
            && self.links_refused.is_empty()
            && self.extras.is_empty()
            && self.dataset_notes.is_empty()
            && self.bootfs_note.is_none()
            && self.capped.is_empty()
    }

    fn line(&self, pool: &str, variant: &str) -> String {
        let open = self
            .open
            .as_ref()
            .map_or_else(|| "opens".to_string(), |t| format!("REFUSED({t})"));
        let refused: usize = self
            .files_refused
            .values()
            .chain(self.links_refused.values())
            .map(Vec::len)
            .sum();
        let tokens: Vec<&String> = self
            .files_refused
            .keys()
            .chain(self.links_refused.keys())
            .collect();
        let mut s = format!(
            "{pool} [{variant}] {open} files ok/wrong/missing {}/{}/{} links ok/wrong/missing {}/{}/{} refused {refused}{} extras {} stat rows ok {} listed only {} {:.1}s",
            self.files_ok,
            self.files_wrong.len(),
            self.files_missing.len(),
            self.links_ok,
            self.links_wrong.len(),
            self.links_missing.len(),
            if tokens.is_empty() {
                String::new()
            } else {
                format!(" {tokens:?}")
            },
            self.extras.len(),
            self.stats_ok,
            self.listed_only,
            self.secs
        );
        if let Some(p) = &self.panic {
            let _ = write!(s, " PANIC({p})");
        }
        for n in &self.peek_wrong {
            let _ = write!(s, " | WRONG PEEK: {n}");
        }
        for n in &self.peek_refused {
            let _ = write!(s, " | peek refused: {n}");
        }
        for n in &self.capped {
            let _ = write!(s, " | cap: {n}");
        }
        for n in &self.dataset_notes {
            let _ = write!(s, " | datasets: {n}");
        }
        if let Some(n) = &self.bootfs_note {
            let _ = write!(s, " | bootfs: {n}");
        }
        for (what, list) in [
            ("WRONG FILE", &self.files_wrong),
            ("WRONG LINK", &self.links_wrong),
            ("missing file", &self.files_missing),
            ("missing link", &self.links_missing),
            ("extra", &self.extras),
        ] {
            for item in list.iter().take(4) {
                let _ = write!(s, "\n    {what}: {item}");
            }
            if list.len() > 4 {
                let _ = write!(s, "\n    {what}: ... {} more", list.len() - 4);
            }
        }
        for (token, list) in self.files_refused.iter().chain(self.links_refused.iter()) {
            let _ = write!(
                s,
                "\n    refused {token} x{}: {}",
                list.len(),
                list.iter()
                    .take(6)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        s
    }
}

struct Row {
    index: usize,
    is_link: bool,
    size: u64,
    sha: String,
    target: String,
    path: Vec<u8>,
}

struct Dataset {
    rel: String,
    mount_tail: Option<String>,
}

struct PoolMeta {
    dir: PathBuf,
    name: String,
    pool: String,
    guid: String,
    members: Vec<String>,
    topology: String,
    bootfs: Option<String>,
    gpt: bool,
    datasets: Option<Vec<Dataset>>,
    all_names: Option<BTreeSet<String>>,
    rows: Vec<Row>,
    /// Read one file in this many (all of them when 1): The committed
    /// `real_names` has 1,212 names, and a lookup lists the whole directory.
    /// Every name is still compared against the listing.
    read_every: usize,
    /// `contents.stat.tsv`: kind, inode and size of every entry, directories too.
    stats: Vec<StatRow>,
}

struct StatRow {
    kind: char,
    inode: u64,
    size: u64,
    path: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The text the batch's `contents.py` writes for a byte string: UTF-8 with
/// `\xNN` for each undecodable byte, and tab and newline escaped.
fn py_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out.replace('\t', "\\t").replace('\n', "\\n")
}

fn read_contents(t: &Path, name: &str) -> (Vec<Row>, Vec<StatRow>) {
    let mut rows = Vec::new();
    for line in std::fs::read_to_string(t.join("contents.tsv"))
        .unwrap()
        .lines()
    {
        let c: Vec<&str> = line.split('\t').collect();
        match c[0] {
            "f" => rows.push(Row {
                index: rows.len(),
                is_link: false,
                size: c[2].parse().unwrap(),
                sha: c[3].to_string(),
                target: String::new(),
                path: unhex(c[4]),
            }),
            "l" => rows.push(Row {
                index: rows.len(),
                is_link: true,
                size: 0,
                sha: String::new(),
                target: c[2].to_string(),
                path: unhex(c[3]),
            }),
            other => panic!("{name}: unknown row kind {other}"),
        }
    }
    let mut stats = Vec::new();
    if let Ok(text) = std::fs::read_to_string(t.join("contents.stat.tsv")) {
        for line in text.lines() {
            let c: Vec<&str> = line.split('\t').collect();
            assert_eq!(c[0], "s", "{name}: stat row");
            stats.push(StatRow {
                kind: c[2].chars().next().unwrap(),
                inode: c[5].parse().unwrap(),
                size: c[6].parse().unwrap(),
                path: unhex(c[7]),
            });
        }
    }
    (rows, stats)
}

fn load_meta(dir: &Path) -> PoolMeta {
    let pj: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("pool.json")).unwrap()).unwrap();
    let t = dir.join("transcripts");
    let name = pj["name"].as_str().unwrap().to_string();
    let pool_name = pj["pool"].as_str().unwrap_or(&name).to_string();
    let members = pj["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect();
    let topology = pj["topology"].as_str().unwrap_or("").to_string();
    let bootfs = pj["facts"]["bootfs"].as_str().map(String::from);
    let gpt = topology.contains("gpt") || topology.contains("bootable");

    let mut mounts: HashMap<String, String> = HashMap::new();
    if let Ok(s) = std::fs::read_to_string(t.join("zfs-list.txt")) {
        for line in s.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() == 4 && cols[1] == "filesystem" {
                if let Some((_, tail)) = cols[3].split_once("/mnt/") {
                    mounts.insert(cols[0].to_string(), tail.to_string());
                } else if cols[3].ends_with("/mnt") {
                    mounts.insert(cols[0].to_string(), String::new());
                }
            }
        }
    }
    let (datasets, all_names) = match std::fs::read_to_string(t.join("datasets.tsv")) {
        Ok(s) => {
            let mut list = Vec::new();
            let mut names = BTreeSet::new();
            for line in s.lines() {
                let (full, kind) = line.split_once('\t').unwrap();
                if full.contains('@') || !matches!(kind, "filesystem" | "volume") {
                    continue;
                }
                let rel = full
                    .strip_prefix(&pool_name)
                    .unwrap_or(full)
                    .trim_start_matches('/')
                    .to_string();
                names.insert(rel.clone());
                if kind == "filesystem" {
                    list.push(Dataset {
                        mount_tail: mounts.get(full).cloned(),
                        rel,
                    });
                }
            }
            (Some(list), Some(names))
        }
        Err(_) => (None, None),
    };

    let (rows, stats) = read_contents(&t, &name);
    PoolMeta {
        dir: dir.to_path_buf(),
        name,
        pool: pool_name,
        guid: pj["guid"].as_str().unwrap_or("").to_string(),
        members,
        topology,
        bootfs,
        gpt,
        datasets,
        all_names,
        rows,
        read_every: pj["read_every"]
            .as_u64()
            .map_or(1, |n| usize::try_from(n).unwrap()),
        stats,
    }
}

/// The dataset a `contents.tsv` label names: the mountpoint's last component,
/// else the dataset's own last component, each also tried with a `-suffix`
/// (`boot-after`, `boot-dup`) cut off, else the pool's `bootfs` with the whole
/// path inside it (the bootable GPT pools record the tree with no label).
fn dataset_of(meta: &PoolMeta, path: &[u8]) -> Option<(String, Vec<Vec<u8>>)> {
    let comps: Vec<Vec<u8>> = path
        .split(|b| *b == b'/')
        .filter(|c| !c.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    let first = String::from_utf8_lossy(comps.first()?).into_owned();
    if let Some(list) = &meta.datasets {
        let by = |label: &str| -> Option<String> {
            let mounted: Vec<&Dataset> = list
                .iter()
                .filter(|d| d.mount_tail.as_deref() == Some(label))
                .collect();
            if mounted.len() == 1 {
                return Some(mounted[0].rel.clone());
            }
            let named: Vec<&Dataset> = list
                .iter()
                .filter(|d| !d.rel.is_empty() && d.rel.rsplit('/').next() == Some(label))
                .collect();
            (named.len() == 1).then(|| named[0].rel.clone())
        };
        let hit = by(&first).or_else(|| first.rsplit_once('-').and_then(|(stem, _)| by(stem)));
        if let Some(rel) = hit {
            return Some((rel, comps[1..].to_vec()));
        }
    }
    meta.bootfs.clone().map(|b| (b, comps))
}

fn decompress(zst: &Path, out: &Path) {
    if out.metadata().is_ok_and(|m| m.len() > 0) {
        return;
    }
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let mut dec = ruzstd::decoding::StreamingDecoder::new(File::open(zst).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e:?}", zst.display()));
    let part = out.with_extension("part");
    let mut f = File::create(&part).unwrap();
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let mut n = 0;
        while n < buf.len() {
            let got = dec.read(&mut buf[n..]).unwrap();
            if got == 0 {
                break;
            }
            n += got;
        }
        if n == 0 {
            break;
        }
        if buf[..n].iter().all(|b| *b == 0) {
            f.seek(SeekFrom::Current(i64::try_from(n).unwrap()))
                .unwrap();
        } else {
            f.write_all(&buf[..n]).unwrap();
        }
        len += n as u64;
    }
    f.set_len(len).unwrap();
    std::fs::rename(part, out).unwrap();
}

/// The EFI System Partition's type GUID as stored on disk.
const ESP: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// First and size of the first GPT partition that isn't the EFI System
/// Partition, or the whole device when there's no GPT.
fn zfs_extent(file: &File) -> (u64, u64) {
    let whole = file.metadata().unwrap().len();
    let mut hdr = [0u8; 512];
    if file.read_exact_at(&mut hdr, 512).is_err() || &hdr[..8] != b"EFI PART" {
        return (0, whole);
    }
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let table = u64_at(&hdr, 72) * 512;
    let count = u64::from(u32_at(&hdr, 80));
    let size = u64::from(u32_at(&hdr, 84));
    for i in 0..count {
        let mut e = vec![0u8; usize::try_from(size).unwrap()];
        file.read_exact_at(&mut e, table + i * size).unwrap();
        if e[..16] == [0u8; 16] || e[..16] == ESP {
            continue;
        }
        let (first, last) = (u64_at(&e, 32), u64_at(&e, 40));
        return (first * 512, (last + 1 - first) * 512);
    }
    (0, whole)
}

fn open_members(meta: &PoolMeta, raw: &Path, keep: &[usize]) -> Vec<PoolMember<Device>> {
    keep.iter()
        .map(|&i| {
            let m = &meta.members[i];
            let img = raw.join(&meta.name).join(m.trim_end_matches(".zst"));
            decompress(&meta.dir.join("images").join(m), &img);
            let file = File::open(&img).unwrap();
            let (base, len) = if meta.gpt {
                zfs_extent(&file)
            } else {
                (0, file.metadata().unwrap().len())
            };
            PoolMember::new(Device { file, base }, len)
        })
        .collect()
}

fn token(e: &Error) -> String {
    match e {
        Error::BadLabel(r) => format!("{}:{r:?}", e.token()),
        _ => e.token().to_string(),
    }
}

/// Every entry under a dataset's root, by path bytes, with its object number.
fn walk(zfs: &mut Zfs<Device>, ds: &[&str]) -> Result<BTreeMap<Vec<u8>, (EntryKind, u64)>, Error> {
    let mut found = BTreeMap::new();
    let mut stack: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
    while let Some(dir) = stack.pop() {
        let comps: Vec<&[u8]> = dir.iter().map(Vec::as_slice).collect();
        for e in zfs.read_dir_raw(ds, &comps)? {
            let mut child = dir.clone();
            child.push(e.name_bytes().to_vec());
            assert_eq!(
                e.name().map(str::as_bytes),
                std::str::from_utf8(e.name_bytes()).ok().map(str::as_bytes),
                "name() disagrees with name_bytes()"
            );
            found.insert(child.join(&b'/'), (e.kind, e.object_id));
            if e.kind == EntryKind::Directory {
                stack.push(child);
            }
        }
    }
    Ok(found)
}

fn read_whole(
    zfs: &mut Zfs<Device>,
    ds: &[&str],
    comps: &[&[u8]],
) -> Result<(u64, String, u64), Error> {
    let stat = zfs.stat_raw(ds, comps)?;
    let mut sha = Sha256::new();
    let mut off = 0u64;
    while off < stat.size {
        let got = zfs.read_at_raw(ds, comps, off, CHUNK)?;
        if got.is_empty() {
            break;
        }
        sha.update(&got);
        off += got.len() as u64;
    }
    let sha = hex(&sha.finalize());
    // The whole-file call must agree with the windowed one.
    if (1 << 20..=64 << 20).contains(&off) {
        let whole = zfs.read_raw(ds, comps)?;
        let whole_sha = hex(&Sha256::digest(&whole));
        if whole_sha != sha {
            return Ok((
                whole.len() as u64,
                format!("read_raw {whole_sha}"),
                stat.size,
            ));
        }
    }
    Ok((off, sha, stat.size))
}

fn check_datasets(meta: &PoolMeta, zfs: &mut Zfs<Device>, rep: &mut Report) {
    if let Some(want) = &meta.all_names {
        match zfs.datasets() {
            Ok(list) => {
                let got: BTreeSet<String> = list.iter().map(|d| d.join("/")).collect();
                let missing: Vec<&String> = want.difference(&got).collect();
                let extra: Vec<&String> = got.difference(want).collect();
                let note = format!(
                    "{} of {} expected not listed (first {:?}); limit is {}",
                    missing.len(),
                    want.len(),
                    missing.first(),
                    lamzfs::MAX_DATASETS
                );
                if missing.len() == want.len().saturating_sub(lamzfs::MAX_DATASETS)
                    && !missing.is_empty()
                {
                    rep.capped.push(note);
                } else if !missing.is_empty() {
                    rep.dataset_notes.push(note);
                }
                if !extra.is_empty() {
                    rep.dataset_notes.push(format!(
                        "{} listed but not in the transcript (first {:?})",
                        extra.len(),
                        extra.first()
                    ));
                }
            }
            Err(e) => rep
                .dataset_notes
                .push(format!("datasets() failed: {}", token(&e))),
        }
    }
    if let Some(want) = &meta.bootfs {
        let want: Vec<String> = want.split('/').map(String::from).collect();
        match zfs.bootfs() {
            Ok(Some(got)) if got == want => {}
            Err(Error::Inconsistent {
                token: "bootfs_depth",
                ..
            }) if want.len() > lamzfs::MAX_DATASET_DEPTH => {
                rep.capped
                    .push(format!("bootfs() is {} deep: bootfs_depth", want.len()));
            }
            other => rep.bootfs_note = Some(format!("want {want:?}, got {other:?}")),
        }
    }
}

fn check_stat_rows(
    zfs: &mut Zfs<Device>,
    ds_rel: &str,
    stat_rows: &BTreeMap<Vec<u8>, &StatRow>,
    found: &BTreeMap<Vec<u8>, (EntryKind, u64)>,
    rep: &mut Report,
) {
    let ds: Vec<&str> = ds_rel.split('/').filter(|c| !c.is_empty()).collect();
    for (path, st) in stat_rows {
        let shown = format!("{ds_rel}/{}", py_text(path));
        let Some((kind, object)) = found.get(path) else {
            rep.files_missing
                .push(format!("{shown}: in contents.stat.tsv but not listed"));
            continue;
        };
        let want = match st.kind {
            'f' => EntryKind::Regular,
            'd' => EntryKind::Directory,
            'l' => EntryKind::Symlink,
            _ => EntryKind::Other,
        };
        if *kind != want || *object != st.inode {
            rep.files_wrong.push(format!(
                "{shown}: listed {kind:?} object {object}, stat says {:?} inode {}",
                st.kind, st.inode
            ));
            continue;
        }
        rep.stats_ok += 1;
        if st.kind == 'f' {
            let comps: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
            match zfs.stat_raw(&ds, &comps) {
                Ok(got) if got.size == st.size => {}
                other => rep.files_wrong.push(format!(
                    "{shown}: stat size {other:?}, contents.stat.tsv says {}",
                    st.size
                )),
            }
        }
    }
}

struct Walked<'a> {
    ds_rel: &'a str,
    found: &'a BTreeMap<Vec<u8>, (EntryKind, u64)>,
}

fn check_row(
    meta: &PoolMeta,
    zfs: &mut Zfs<Device>,
    walked: &Walked<'_>,
    (path, row): (&Vec<u8>, &Row),
    rep: &mut Report,
) {
    let Walked { ds_rel, found } = walked;
    let ds: Vec<&str> = ds_rel.split('/').filter(|c| !c.is_empty()).collect();
    let shown = format!("{ds_rel}/{}", py_text(path));
    let comps: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    let listed = found.get(path).map(|(k, _)| k);
    if row.is_link {
        match zfs.read_link_raw(&ds, &comps) {
            Ok(t) if py_text(&t) == row.target && listed == Some(&EntryKind::Symlink) => {
                rep.links_ok += 1;
            }
            Ok(t) if listed.is_none() => rep.links_missing.push(format!(
                "{shown}: readable ({}) but not listed",
                py_text(&t)
            )),
            Ok(t) => rep.links_wrong.push(format!(
                "{shown}: target {:?} listed {listed:?}, want {:?}",
                py_text(&t),
                row.target
            )),
            Err(Error::NotFound { .. }) => rep.links_missing.push(shown),
            Err(e) => rep.links_refused.entry(token(&e)).or_default().push(shown),
        }
        return;
    }
    if row.index % meta.read_every != 0 && std::str::from_utf8(path).is_ok() {
        if listed == Some(&EntryKind::Regular) {
            rep.listed_only += 1;
        } else {
            rep.files_missing
                .push(format!("{shown}: not listed as a regular file"));
        }
        return;
    }
    match read_whole(zfs, &ds, &comps) {
        Ok((len, sha, stat_size)) if len == row.size && sha == row.sha && stat_size == row.size => {
            if listed == Some(&EntryKind::Regular) {
                rep.files_ok += 1;
            } else {
                rep.files_wrong
                    .push(format!("{shown}: bytes match but listed as {listed:?}"));
            }
        }
        Ok((len, sha, stat_size)) => rep.files_wrong.push(format!(
            "{shown}: read {len} stat {stat_size} want {} sha {} want {}",
            row.size,
            &sha[..12],
            &row.sha[..12]
        )),
        Err(Error::NotFound { .. }) => rep.files_missing.push(shown),
        Err(e) => rep.files_refused.entry(token(&e)).or_default().push(shown),
    }
}

fn compare(meta: &PoolMeta, zfs: &mut Zfs<Device>, rep: &mut Report) {
    check_datasets(meta, zfs, rep);

    let mut by_ds: BTreeMap<String, BTreeMap<Vec<u8>, &Row>> = BTreeMap::new();
    for row in &meta.rows {
        let Some((ds, comps)) = dataset_of(meta, &row.path) else {
            rep.files_missing
                .push(format!("{}: no dataset for the path", py_text(&row.path)));
            continue;
        };
        by_ds.entry(ds).or_default().insert(comps.join(&b'/'), row);
    }

    let mut stats_by_ds: BTreeMap<String, BTreeMap<Vec<u8>, &StatRow>> = BTreeMap::new();
    for st in &meta.stats {
        if let Some((ds, comps)) = dataset_of(meta, &st.path) {
            if !comps.is_empty() {
                stats_by_ds
                    .entry(ds.clone())
                    .or_default()
                    .insert(comps.join(&b'/'), st);
                by_ds.entry(ds).or_default();
            }
        }
    }

    for (ds_rel, expect) in &by_ds {
        let ds: Vec<&str> = ds_rel.split('/').filter(|c| !c.is_empty()).collect();
        let found = match walk(zfs, &ds) {
            Ok(f) => f,
            Err(e) => {
                rep.files_missing
                    .push(format!("{ds_rel}: walk failed with {}", token(&e)));
                continue;
            }
        };
        let stat_rows = stats_by_ds.get(ds_rel);
        for (path, (kind, _)) in &found {
            let known =
                expect.contains_key(path) || stat_rows.is_some_and(|m| m.contains_key(path));
            if !known && (*kind != EntryKind::Directory || stat_rows.is_some()) {
                rep.extras
                    .push(format!("{ds_rel}/{} ({kind:?})", py_text(path)));
            }
        }
        check_stat_rows(
            zfs,
            ds_rel,
            stat_rows.unwrap_or(&BTreeMap::new()),
            &found,
            rep,
        );
        let walked = Walked {
            ds_rel,
            found: &found,
        };
        for entry in expect {
            check_row(meta, zfs, &walked, (entry.0, entry.1), rep);
        }
    }
}

fn run_variant(meta: &PoolMeta, raw: &Path, keep: &[usize]) -> Report {
    let start = Instant::now();
    let mut rep = Report::default();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut members = open_members(meta, raw, keep);
        for (slot, member) in keep.iter().zip(members.iter_mut()) {
            match lamzfs::peek_pool_id(member) {
                Ok(id) if id.guid.to_string() == meta.guid && id.name == meta.pool => {}
                Ok(id) => rep.peek_wrong.push(format!(
                    "member {slot}: peek_pool_id says {} guid {}, want {} {}",
                    id.name, id.guid, meta.pool, meta.guid
                )),
                Err(e) => rep
                    .peek_refused
                    .push(format!("member {slot}: {}", token(&e))),
            }
        }
        match Zfs::import(members) {
            Ok(mut zfs) => {
                compare(meta, &mut zfs, &mut rep);
            }
            Err(e) => rep.open = Some(token(&e)),
        }
    }));
    if let Err(p) = outcome {
        rep.panic = Some(
            p.downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(ToString::to_string))
                .unwrap_or_default(),
        );
    }
    rep.secs = start.elapsed().as_secs_f64();
    rep
}

/// Whether the all-members run's outcome is the one `EXPECTED` allows.
fn judge(pool: &str, rep: &Report) -> Result<(), String> {
    if rep.wrong() {
        return Err("WRONG OUTPUT OR PANIC".into());
    }
    match expected(pool) {
        Expect::Reads if rep.clean() => Ok(()),
        Expect::DatasetCaps => {
            if rep.open.is_none()
                && rep.capped.len() == 2
                && rep.files_refused.is_empty()
                && rep.files_missing.is_empty()
                && rep.extras.is_empty()
                && rep.dataset_notes.is_empty()
                && rep.bootfs_note.is_none()
                && rep.files_ok > 0
            {
                Ok(())
            } else {
                Err("expected only the dataset caps".into())
            }
        }
        Expect::Reads => Err("expected an exact read".into()),
        Expect::Refused(tokens) => match &rep.open {
            Some(t) if tokens.iter().any(|k| t.starts_with(k)) => Ok(()),
            other => Err(format!("expected a refusal in {tokens:?}, got {other:?}")),
        },
        Expect::Partial(tokens) => {
            let only_listed = rep.open.is_none()
                && rep.files_wrong.is_empty()
                && rep
                    .files_refused
                    .keys()
                    .chain(rep.links_refused.keys())
                    .all(|k| tokens.contains(&k.as_str()));
            if only_listed {
                Ok(())
            } else {
                Err(format!("expected only {tokens:?} refusals"))
            }
        }
    }
}

/// The member sets a pool is opened with: all, each one left out, each one
/// alone (mirrors), and reversed. The RAID-Z1 with a `replacing` node also
/// leaves out each pair, since two missing columns are the case that matters
/// (a mirror's pairs are its "only one" runs).
fn member_variants(name: &str, meta: &PoolMeta) -> Vec<(String, Vec<usize>)> {
    let all: Vec<usize> = (0..meta.members.len()).collect();
    let mut variants: Vec<(String, Vec<usize>)> = vec![("all members".into(), all.clone())];
    let redundant = meta.topology.contains("mirror") || meta.topology.contains("raidz1");
    if redundant && all.len() > 1 && all.len() <= 6 {
        for skip in &all {
            variants.push((
                format!("without member {skip}"),
                all.iter().copied().filter(|i| i != skip).collect(),
            ));
        }
        if meta.topology.contains("mirror") {
            for only_one in &all {
                variants.push((format!("only member {only_one}"), vec![*only_one]));
            }
        }
    }
    if name == "real_raidz1_replacing" {
        for a in 0..all.len() {
            for b in a + 1..all.len() {
                variants.push((
                    format!("without members {a} and {b}"),
                    all.iter().copied().filter(|i| *i != a && *i != b).collect(),
                ));
            }
        }
    }
    if all.len() > 1 {
        variants.push((
            "reversed member order".into(),
            all.iter().rev().copied().collect(),
        ));
    }
    variants
}

fn check_variant_expectation(
    name: &str,
    label: &str,
    keep: &[usize],
    rep: &Report,
) -> Option<String> {
    let want = variant_expectation(name, keep)?;
    let got = rep.open.as_deref();
    let ok = match want {
        Ok(()) => rep.clean(),
        Err(token) => got.is_some_and(|t| t.starts_with(token)),
    };
    (!ok).then(|| {
        format!(
            "{name} [{label}]: wanted {want:?}, got open={got:?} clean={}",
            rep.clean()
        )
    })
}

fn run_batch(root: &Path, raw: &Path, keep_raw: bool, only: &[String]) -> Vec<String> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("real_") && p.join("pool.json").exists())
        })
        .collect();
    dirs.sort();

    let mut failures = Vec::new();
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for dir in dirs {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        if !only.is_empty() && !only.iter().any(|o| name.contains(o.as_str())) {
            continue;
        }
        let meta = load_meta(&dir);
        let variants = member_variants(&name, &meta);
        let mut first_signature = String::new();
        for (i, (label, keep)) in variants.iter().enumerate() {
            let rep = run_variant(&meta, raw, keep);
            println!("{}", rep.line(&name, label));
            if i == 0 {
                let verdict = match judge(&name, &rep) {
                    Ok(()) => "as expected",
                    Err(why) => {
                        failures.push(format!("{name}: {why}"));
                        "UNEXPECTED"
                    }
                };
                println!("    => {verdict}");
                *tally
                    .entry(if rep.clean() {
                        "reads exactly"
                    } else if rep.open.is_some() {
                        "refused"
                    } else {
                        "partial"
                    })
                    .or_default() += 1;
            }
            let signature = format!(
                "{:?} {} {} {} {} {}",
                rep.open,
                rep.files_ok,
                rep.links_ok,
                rep.files_refused.values().map(Vec::len).sum::<usize>(),
                rep.files_missing.len(),
                rep.extras.len()
            );
            if i == 0 {
                first_signature = signature;
            } else if label.starts_with("reversed") && signature != first_signature {
                failures.push(format!("{name}: the member order changes the outcome ({first_signature} vs {signature})"));
            }
            if i > 0 && rep.wrong() {
                failures.push(format!("{name} [{label}]: WRONG OUTPUT OR PANIC"));
            }
            failures.extend(check_variant_expectation(&name, label, keep, &rep));
        }
        if !keep_raw {
            let _ = std::fs::remove_dir_all(raw.join(&name));
        }
    }
    println!("tally: {tally:?}");
    failures
}

/// The whole batch, when `LAMZFS_POOLS2` names its `out/` directory.
#[test]
fn the_second_batch_of_real_pools_reads_back_exactly() {
    let Some(root) = std::env::var_os("LAMZFS_POOLS2") else {
        eprintln!("skipped: LAMZFS_POOLS2 isn't set (the batch's out/ directory)");
        return;
    };
    let root = PathBuf::from(root);
    let raw =
        std::env::var_os("LAMZFS_POOLS2_RAW").map_or_else(|| root.join("../raw"), PathBuf::from);
    let keep_raw = std::env::var_os("LAMZFS_POOLS2_KEEP").is_some();
    let only: Vec<String> = std::env::var("LAMZFS_POOLS2_ONLY")
        .map(|s| s.split(',').map(String::from).collect())
        .unwrap_or_default();
    let failures = run_batch(&root, &raw, keep_raw, &only);
    assert!(failures.is_empty(), "failures: {failures:#?}");
}

/// The pools of the batch small enough to commit, under `tests/fixtures/real2/`
/// in the same layout as the batch's `out/`.
#[test]
fn the_committed_pools_of_the_second_batch_read_back_exactly() {
    let root = PathBuf::from(format!(
        "{}/tests/fixtures/real2",
        env!("CARGO_MANIFEST_DIR")
    ));
    let raw = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("real2-raw");
    let failures = run_batch(&root, &raw, false, &[]);
    assert!(failures.is_empty(), "failures: {failures:#?}");
}
