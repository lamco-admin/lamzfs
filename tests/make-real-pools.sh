#!/usr/bin/env bash
# Build the real-ZFS fixtures that the synthetic tests stand in for.
#
# Run this on a machine whose kernel has the ZFS module loaded (zpool, zfs and
# zdb from the same OpenZFS), with sudo, zstd, sha256sum and python3. It needs
# the kernel because only the kernel creates pools; nothing here reads ZFS
# source. Usage: tests/make-real-pools.sh   (from anywhere; writes next to itself)
#
# It writes tests/fixtures/REAL-MANIFEST.json plus one zstd-compressed image per
# pool member, and tests/real_pools.rs checks every entry (the test skips while
# the manifest doesn't exist). Commit the manifest and the images together.
# The images stay small on purpose: Only the first pool carries megabytes of
# incompressible data (about 11 MiB of it across the three members).
#
# What each pool proves, and what a mistake in it would hide:
#
#   real_raidz1_big   RAID-Z1, three members, ashift 12. Files of several MiB,
#                     so multi-sector blocks land in odd mebibytes of the vdev,
#                     where parity and the first data column trade places. The
#                     script counts such blocks with zdb and refuses to record
#                     the pool when there are fewer than ten. The test reads
#                     every file healthy and with each member missing in turn,
#                     and checks bootfs. Closes Z1 against real parity (the
#                     committed vectors prove the data columns only).
#   real_spill_links  Symlinks whose targets don't fit the dnode's bonus buffer,
#                     so ZFS keeps them in a spill block, on a legacy-dnode
#                     dataset and a dnodesize=auto one. The script checks with
#                     zdb that the spill flag is set. Closes the SA spill path
#                     of read_link, never tried against real ZFS.
#   real_pre_sa       A dataset created with ZPL version 4 (before system
#                     attributes): Directories and symlinks (target in the znode
#                     bonus and in the first data block). Regular files are not
#                     readable yet; the manifest says so and the test requires
#                     the typed sa_layout error, never wrong bytes. Closes the
#                     znode symlink paths.
#   real_many_datasets  rpool/ROOT/pve-1 plus more than 256 children of
#                     rpool/data (filesystems and volumes), bootfs set. The
#                     test requires bootfs() to name ROOT/pve-1 and datasets()
#                     to list every dataset. Also confirms what bootfs holds on
#                     disk: The script prints zdb's view of pool_props, which
#                     must show bootfs as the object number of the dataset.
#   real_big_directory  A directory that grew to a fat ZAP with many leaves and
#                     then lost most of its files, so ZFS freed leaves and left
#                     holes. The script requires zdb to show fewer ZAP blocks
#                     than maxblkid + 1. The test lists the directory and
#                     compares every surviving name.
#   real_dedup        dedup=on with duplicate files, to read blocks that carry
#                     the dedup bit.
#
# Not built here, because it can't be captured reliably: A pool in the middle of
# a `zpool replace` or with a hot spare in use (the vdev tree then holds a
# replacing or spare node, which lamzfs reads as an unknown topology).
#
# Set MANY=5000 to also write a 5,000-dataset pool to /var/tmp/lamzfs-real-out
# for a local stress run (too big to commit).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FIX="${FIX:-$HERE/fixtures}"
TRANS="${TRANS:-$FIX/transcripts}"
WORK="$(mktemp -d /var/tmp/lamzfs-real.XXXXXX)"
ALTROOT="$WORK/mnt"
CACHE="$WORK/zpool.cache"
MANY="${MANY:-700}"
mkdir -p "$ALTROOT" "$FIX" "$TRANS"
cleanup() {
  cd /
  for p in $(sudo zpool list -H -o name 2>/dev/null | grep '^lamzr_'); do
    sudo zpool destroy -f "$p" 2>/dev/null || true
  done
  sudo rm -rf "$WORK"
}
trap cleanup EXIT

die() { echo "error: $*" >&2; exit 1; }

# random_file <bytes> <path>: Incompressible data.
random_file() { head -c "$1" /dev/urandom > "$2"; }

# pattern_file <bytes> <path>: Compressible data.
pattern_file() {
  python3 -c "import sys; sys.stdout.buffer.write((b'lamzfs-pattern-%08d\n' % 7 * (int(sys.argv[1]) // 22 + 1))[:int(sys.argv[1])])" "$1" > "$2"
}

make_images() {
  local n="$1" size="$2" i
  for i in $(seq 0 $((n - 1))); do
    rm -f "$WORK/m$i.img"
    truncate -s "$size" "$WORK/m$i.img"
    echo "$WORK/m$i.img"
  done
}

# create_pool <pool> <vdev spec...>
# The cachefile lets zdb open the pool while it's imported (cachefile=none
# makes "zdb <pool>" fail with "no such pool or dataset").
create_pool() {
  local pool="$1"; shift
  sudo zpool create -f -o cachefile="$CACHE" -o ashift=12 -R "$ALTROOT" -O mountpoint=none "$pool" "$@"
}

# live_zdb <zdb args...>: zdb on an imported pool.
live_zdb() { sudo zdb -U "$CACHE" "$@"; }

# exported_zdb <dir> <zdb args...>: zdb on an exported pool whose members are in <dir>.
exported_zdb() { local d="$1"; shift; sudo zdb -e -p "$d" "$@"; }

# member_dir <name> <image...>: A directory of links to the members, for -d/-p.
member_dir() {
  local name="$1"; shift
  mkdir -p "$WORK/dir-$name"
  local img
  for img in "$@"; do ln -sf "$img" "$WORK/dir-$name/"; done
  echo "$WORK/dir-$name"
}

# record_props <name> <pool>: zpool and zfs properties while the pool is imported.
record_props() {
  local name="$1" pool="$2"
  { zfs version; echo; sudo zpool get all "$pool"; echo; sudo zpool status "$pool"; } > "$TRANS/$name.zpool-get-all.txt"
  sudo zfs get -r -s local,received,default all "$pool" 2>/dev/null | head -c 400000 > "$TRANS/$name.zfs-get-all.txt" || true
  sudo zfs list -r -t all -o name,type,used,mountpoint "$pool" > "$TRANS/$name.zfs-list.txt" 2>&1 || true
}

# record_contents <name> <label> <root>: Expected contents of a mounted tree:
# "f<TAB>path<TAB>size<TAB>sha256" per file and "l<TAB>path<TAB>target" per symlink.
record_contents() {
  local name="$1" label="$2" root="$3"
  sync
  (cd "$root" && {
    find . -type f | sort | while IFS= read -r f; do
      printf 'f\t%s\t%s\t%s\n' "$label${f#.}" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
    done
    find . -type l | sort | while IFS= read -r f; do
      printf 'l\t%s\t%s\n' "$label${f#.}" "$(readlink "$f")"
    done
  }) >> "$TRANS/$name.contents.tsv"
}

# record_zdb <name> <pool> <dir> [dataset...]: zdb views of the exported pool.
# bootfs lives in the pool_props ZAP, whose object number is in the object
# directory (object 1 of the MOS).
record_zdb() {
  local name="$1" pool="$2" dir="$3"; shift 3
  local out="$TRANS/$name.zdb"
  mkdir -p "$out"
  exported_zdb "$dir" -C "$pool" > "$out/C.txt" 2>&1 || true
  exported_zdb "$dir" -dd "$pool" > "$out/dd.txt" 2>&1 || true
  exported_zdb "$dir" -dddd "$pool" 1 > "$out/mos-object-directory.txt" 2>&1 || true
  local props
  props="$(grep -oE 'pool_props = [0-9]+' "$out/mos-object-directory.txt" | head -1 | grep -oE '[0-9]+$' || true)"
  if [ -n "$props" ]; then
    exported_zdb "$dir" -dddd "$pool" "$props" > "$out/pool_props.txt" 2>&1 || true
  fi
  exported_zdb "$dir" -DD "$pool" > "$out/DD.txt" 2>&1 || true
  local ds
  for ds in "$@"; do
    exported_zdb "$dir" -dddd "$pool/$ds" > "$out/dddd-${ds//\//_}.txt" 2>&1 || true
  done
  local img
  for img in "$dir"/*; do
    sudo zdb -l "$img" > "$out/labels-$(basename "$img").txt" 2>&1 || true
  done
}

# hash_tree <root> <out>: "relative-path<TAB>sha256" for every regular file.
hash_tree() {
  sync
  (cd "$1" && find . -type f | sort | while IFS= read -r f; do
    printf '%s\t%s\n' "${f#.}" "$(sha256sum "$f" | cut -d' ' -f1)"
  done) > "$2"
}

# finish <name> <pool> <facts.json> <image...>: export, store the images and
# keep the facts for the manifest. The pool's guid goes into the facts.
finish() {
  local name="$1" pool="$2" facts="$3"; shift 3
  local guid; guid="$(sudo zpool get -H -o value guid "$pool")"
  record_props "$name" "$pool"
  sudo zpool sync "$pool"
  sudo zpool export "$pool"
  record_zdb "$name" "$pool" "$(member_dir "$name" "$@")" ${ZDB_DATASETS:-}
  local idx=0 img members=()
  for img in "$@"; do
    cp --sparse=always "$img" "$img.sparse"
    zstd -q -19 -f "$img.sparse" -o "$FIX/${name}.${idx}.img.zst"
    members+=("${name}.${idx}.img.zst")
    idx=$((idx + 1))
  done
  python3 - "$facts" "$name" "$pool" "$guid" "${members[@]}" > "$WORK/$name.entry.json" <<'PY'
import json, sys
facts = json.load(open(sys.argv[1]))
facts.update(name=sys.argv[2], pool=sys.argv[3], guid=sys.argv[4], members=sys.argv[5:])
print(json.dumps(facts))
PY
  echo "built $name (guid $guid)"
}

# files_json <hashes> [dataset]: [{"path":..,"sha256":..}] from hash_tree output.
files_json() {
  python3 - "$1" "${2:-}" <<'PY'
import json, sys
out = []
for line in open(sys.argv[1]):
    path, sha = line.rstrip('\n').split('\t')
    entry = {"path": path, "sha256": sha}
    if sys.argv[2]:
        entry["dataset"] = sys.argv[2]
    out.append(entry)
print(json.dumps(out))
PY
}

# link_json <dataset> <root> <name...>: target of each symlink, hex-encoded.
link_json() {
  local ds="$1" root="$2"; shift 2
  python3 - "$ds" "$root" "$@" <<'PY'
import json, os, sys
ds, root = sys.argv[1:3]
print(json.dumps([{"dataset": ds, "path": "/" + n,
                   "target_hex": os.readlink(os.path.join(root, n)).encode().hex()}
                  for n in sys.argv[3:]]))
PY
}

# ---------------------------------------------------------------------------

build_raidz1_big() {
  local name=real_raidz1_big pool=lamzr_rzbig
  mapfile -t imgs < <(make_images 3 256M)
  create_pool "$pool" raidz1 "${imgs[@]}"
  sudo zfs create -o mountpoint=none "$pool/ROOT"
  sudo zfs create -o mountpoint=/boot -o compression=lz4 "$pool/ROOT/boot"
  sudo zfs create -o mountpoint=/large -o recordsize=1M "$pool/ROOT/large"
  sudo zpool set bootfs="$pool/ROOT/boot" "$pool"
  sudo chmod 777 "$ALTROOT/boot" "$ALTROOT/large"
  random_file 6291456 "$ALTROOT/boot/vmlinuz-big"
  random_file 2621440 "$ALTROOT/boot/initrd-mid"
  pattern_file 8388608 "$ALTROOT/boot/initrd-compressible"
  random_file 3145728 "$ALTROOT/large/large-record.bin"
  hash_tree "$ALTROOT/boot" "$WORK/$name.boot"
  hash_tree "$ALTROOT/large" "$WORK/$name.large"
  record_contents "$name" /boot "$ALTROOT/boot"
  record_contents "$name" /large "$ALTROOT/large"
  # Blocks of more than one sector at an odd mebibyte of the vdev: The DVA
  # offset, in sectors, has bit 11 set.
  sudo zpool sync "$pool"
  sudo zpool export "$pool"
  mkdir -p "$WORK/exported"; for i in 0 1 2; do ln -sf "${imgs[$i]}" "$WORK/exported/"; done
  # zdb -ddddd lists every block as "L0 0:<byte offset>:<allocated size>".
  local odd=0 ds
  mkdir -p "$TRANS/$name.zdb"
  for ds in ROOT/boot ROOT/large; do
    exported_zdb "$WORK/exported" -ddddd "$pool/$ds" > "$TRANS/$name.zdb/ddddd-${ds//\//_}.txt" 2>&1 || true
    odd=$((odd + $(python3 -c '
import re, sys
n = 0
for line in sys.stdin:
    d = re.search(r"\bL0 0:([0-9a-f]+):([0-9a-f]+)\b", line)
    if d and (int(d.group(1), 16) >> 20) & 1 and int(d.group(2), 16) > 4096:
        n += 1
print(n)' < "$TRANS/$name.zdb/ddddd-${ds//\//_}.txt")))
  done
  [ "$odd" -ge 10 ] || die "$name: only $odd multi-sector blocks in odd mebibytes; enlarge the files"
  echo "$name: $odd multi-sector blocks in odd mebibytes"
  python3 "$HERE/raidz-vectors.py" "$WORK/exported" "$pool" "$TRANS/$name.zdb" "$TRANS/$name.zdb/raidz-vectors.json" \
    > "$TRANS/$name.zdb/raidz-vectors.txt" 2>&1 || echo "warning: raidz vectors failed (see $TRANS/$name.zdb/raidz-vectors.txt)"
  sudo zpool import -d "$WORK/exported" -R "$ALTROOT" -N "$pool"
  python3 - "$WORK/$name.facts" "$(files_json "$WORK/$name.boot" ROOT/boot)" "$(files_json "$WORK/$name.large" ROOT/large)" <<'PY'
import json, sys
files = json.loads(sys.argv[2]) + json.loads(sys.argv[3])
json.dump({"topology": "raidz1", "dataset": "ROOT/boot", "bootfs": "ROOT/boot",
           "degraded": True, "files": files}, open(sys.argv[1], "w"))
PY
  ZDB_DATASETS="ROOT ROOT/boot ROOT/large" finish "$name" "$pool" "$WORK/$name.facts" "${imgs[@]}"
}

build_spill_links() {
  local name=real_spill_links pool=lamzr_links
  mapfile -t imgs < <(make_images 1 128M)
  create_pool "$pool" "${imgs[@]}"
  sudo zfs create -o mountpoint=/legacy -o xattr=sa -o dnodesize=legacy "$pool/legacy"
  sudo zfs create -o mountpoint=/auto -o xattr=sa -o dnodesize=auto "$pool/auto"
  sudo chmod 777 "$ALTROOT/legacy" "$ALTROOT/auto"
  local ds root n len
  for ds in legacy auto; do
    root="$ALTROOT/$ds"
    echo "$ds file" > "$root/target"
    for len in 20 200 400 800 1500 4000; do
      ln -s "$(python3 -c "print('/' + 'a' * ($len - 1))")" "$root/link$len"
    done
  done
  sudo zpool sync "$pool"
  record_contents "$name" /legacy "$ALTROOT/legacy"
  record_contents "$name" /auto "$ALTROOT/auto"
  local spilled=0 inode
  mkdir -p "$TRANS/$name.zdb"
  for ds in legacy auto; do
    for len in 20 200 400 800 1500 4000; do
      inode="$(stat -c %i "$ALTROOT/$ds/link$len")"
      live_zdb -dddd "$pool/$ds" "$inode" > "$TRANS/$name.zdb/object-$ds-link$len-ino$inode.txt" 2>&1 || true
      case "$len" in 1500|4000)
        grep -q SPILL_BLKPTR "$TRANS/$name.zdb/object-$ds-link$len-ino$inode.txt" && spilled=$((spilled + 1)) ;;
      esac
    done
  done
  [ "$spilled" -ge 2 ] || die "$name: no symlink used a spill block ($spilled)"
  python3 - "$WORK/$name.facts" "$(link_json legacy "$ALTROOT/legacy" link20 link200 link400 link800 link1500 link4000)" "$(link_json auto "$ALTROOT/auto" link20 link200 link400 link800 link1500 link4000)" <<'PY'
import json, sys
json.dump({"topology": "single", "dataset": "legacy",
           "links": json.loads(sys.argv[2]) + json.loads(sys.argv[3])}, open(sys.argv[1], "w"))
PY
  ZDB_DATASETS="legacy auto" finish "$name" "$pool" "$WORK/$name.facts" "${imgs[@]}"
}

build_pre_sa() {
  local name=real_pre_sa pool=lamzr_presa
  mapfile -t imgs < <(make_images 1 128M)
  create_pool "$pool" "${imgs[@]}"
  sudo zfs create -o mountpoint=/old -o version=4 "$pool/old"
  [ "$(sudo zfs get -H -o value version "$pool/old")" = 4 ] || die "$name: dataset isn't ZPL version 4"
  sudo chmod 777 "$ALTROOT/old"
  local root="$ALTROOT/old" len
  mkdir "$root/dir"
  echo "pre-SA file" > "$root/dir/file"
  for len in 20 55 56 57 200; do
    ln -s "$(python3 -c "print('/' + 'b' * ($len - 1))")" "$root/link$len"
  done
  hash_tree "$root" "$WORK/$name.hashes"
  record_contents "$name" /old "$root"
  sudo zpool sync "$pool"
  local ino
  mkdir -p "$TRANS/$name.zdb"
  for ino in $(stat -c %i "$root/dir" "$root/dir/file" "$root"/link*); do
    live_zdb -dddd "$pool/old" "$ino" > "$TRANS/$name.zdb/object-ino$ino.txt" 2>&1 || true
  done
  python3 - "$WORK/$name.facts" "$(link_json old "$root" link20 link55 link56 link57 link200)" "$(files_json "$WORK/$name.hashes" old)" <<'PY'
import json, sys
json.dump({"topology": "single", "dataset": "old", "pre_sa": True,
           "links": json.loads(sys.argv[2]), "files": json.loads(sys.argv[3])},
          open(sys.argv[1], "w"))
PY
  ZDB_DATASETS="old" finish "$name" "$pool" "$WORK/$name.facts" "${imgs[@]}"
}

# many_pool <name> <pool> <count> <size> <outdir>
many_pool() {
  local name="$1" pool="$2" count="$3" size="$4" out="$5"
  mapfile -t imgs < <(make_images 1 "$size")
  create_pool "$pool" "${imgs[@]}"
  sudo zfs create -o mountpoint=none "$pool/ROOT"
  sudo zfs create -o mountpoint=/ "$pool/ROOT/pve-1"
  sudo zfs create -o mountpoint=none "$pool/data"
  sudo zpool set bootfs="$pool/ROOT/pve-1" "$pool"
  sudo chmod 777 "$ALTROOT"
  echo "hello from the boot dataset" > "$ALTROOT/hello"
  local i
  for i in $(seq 1 "$count"); do
    if [ $((i % 2)) = 0 ]; then
      sudo zfs create -s -V 1M -o volmode=none "$pool/data/vm-$i-disk-0"
    else
      sudo zfs create "$pool/data/subvol-$i-disk-0"
    fi
  done
  hash_tree "$ALTROOT" "$WORK/$name.hashes"
  record_contents "$name" "" "$ALTROOT"
  record_props "$name" "$pool"
  local total; total="$(sudo zfs list -H -r -o name "$pool" | wc -l)"
  python3 - "$WORK/$name.facts" "$(files_json "$WORK/$name.hashes" ROOT/pve-1)" "$total" <<'PY'
import json, sys
json.dump({"topology": "single", "dataset": "ROOT/pve-1", "bootfs": "ROOT/pve-1",
           "min_datasets": int(sys.argv[3]), "files": json.loads(sys.argv[2])}, open(sys.argv[1], "w"))
PY
  local guid; guid="$(sudo zpool get -H -o value guid "$pool")"
  sudo zpool sync "$pool"
  sudo zpool export "$pool"
  mkdir -p "$WORK/exported-many"; ln -sf "${imgs[0]}" "$WORK/exported-many/"
  record_zdb "$name" "$pool" "$WORK/exported-many" ROOT/pve-1
  echo "--- $name: pool_props as zdb sees it (bootfs must be the dataset's object number) ---"
  grep -E 'pool_props' "$TRANS/$name.zdb/mos-object-directory.txt" || true
  grep -E "ROOT/pve-1 \[ZPL\]" "$TRANS/$name.zdb/dd.txt" || true
  grep -E 'bootfs' "$TRANS/$name.zdb/pool_props.txt" || true
  if [ "$out" = fixtures ]; then
    cp --sparse=always "${imgs[0]}" "${imgs[0]}.sparse"
    zstd -q -19 -f "${imgs[0]}.sparse" -o "$FIX/${name}.0.img.zst"
    python3 - "$WORK/$name.facts" "$name" "$pool" "$guid" "${name}.0.img.zst" > "$WORK/$name.entry.json" <<'PY'
import json, sys
facts = json.load(open(sys.argv[1]))
facts.update(name=sys.argv[2], pool=sys.argv[3], guid=sys.argv[4], members=sys.argv[5:])
print(json.dumps(facts))
PY
  else
    mkdir -p "$out"; cp --sparse=always "${imgs[0]}" "${imgs[0]}.sparse"; zstd -q -19 -f "${imgs[0]}.sparse" -o "$out/${name}.0.img.zst"
  fi
  echo "built $name ($total datasets)"
}

build_many_datasets() {
  many_pool real_many_datasets lamzr_many "$MANY" 512M fixtures
  if [ "$MANY" -lt 5000 ] && [ "${STRESS:-0}" = 1 ]; then
    many_pool stress_many_datasets lamzr_many5k 5000 2G /var/tmp/lamzfs-real-out
  fi
}

build_big_directory() {
  local name=real_big_directory pool=lamzr_bigdir
  mapfile -t imgs < <(make_images 1 256M)
  create_pool "$pool" "${imgs[@]}"
  sudo zfs create -o mountpoint=/big "$pool/big"
  sudo chmod 777 "$ALTROOT/big"
  local root="$ALTROOT/big"
  mkdir "$root/d"
  python3 - "$root/d" <<'PY'
import os, sys
for i in range(30000):
    open(os.path.join(sys.argv[1], 'file-%06d-%s' % (i, 'x' * 40)), 'w').close()
PY
  sync; sudo zpool sync "$pool"
  python3 - "$root/d" <<'PY'
import os, sys
names = sorted(os.listdir(sys.argv[1]))
for n in names:
    if int(n.split('-')[1]) % 1000 != 0:
        os.unlink(os.path.join(sys.argv[1], n))
PY
  sync; sudo zpool sync "$pool"; sleep 6; sudo zpool sync "$pool"
  local dir_obj; dir_obj="$(stat -c %i "$root/d")"
  # Punch holes over the freed space so the image compresses to a few MiB.
  sudo zpool trim -w "$pool" || true
  record_contents "$name" /big "$root"
  record_props "$name" "$pool"
  sudo zpool export "$pool"
  mkdir -p "$WORK/exported-big"; ln -sf "${imgs[0]}" "$WORK/exported-big/"
  mkdir -p "$TRANS/$name.zdb"
  exported_zdb "$WORK/exported-big" -dddd "$pool/big" "$dir_obj" > "$TRANS/$name.zdb/directory-object-$dir_obj.txt" 2>&1 || true
  exported_zdb "$WORK/exported-big" -ddddd "$pool/big" "$dir_obj" > "$TRANS/$name.zdb/directory-object-$dir_obj-blocks.txt" 2>&1 || true
  local stats; stats="$(cat "$TRANS/$name.zdb/directory-object-$dir_obj.txt")"
  # "Total blocks" in the ZAP statistics is the allocation high-water mark
  # (maxblkid + 1) and never drops, so count the data blocks zdb lists, holes (listed as "L0 0:0:0") excluded.
  local maxblk total
  maxblk="$(echo "$stats" | sed_free_field 'dnode maxblkid')"
  total="$(grep ' L0 0:' "$TRANS/$name.zdb/directory-object-$dir_obj-blocks.txt" | grep -vc ' L0 0:0:0 ' || true)"
  echo "$name: maxblkid=$maxblk live ZAP blocks=$total"
  [ "$total" -lt $((maxblk + 1)) ] || die "$name: the ZAP has no freed leaf (maxblkid $maxblk, $total blocks); delete more"
  sudo zpool import -d "$WORK/exported-big" -R "$ALTROOT" -N "$pool"
  sudo zfs mount "$pool/big"
  python3 - "$WORK/$name.facts" "$root/d" <<'PY'
import json, os, sys
names = sorted(os.listdir(sys.argv[2]))
json.dump({"topology": "single", "dataset": "big",
           "dir_listing": {"dir": "/d", "names": names}}, open(sys.argv[1], "w"))
PY
  ZDB_DATASETS="big" finish "$name" "$pool" "$WORK/$name.facts" "${imgs[@]}"
}

# sed_free_field <label>: the number after "<label>:" on a zdb line.
sed_free_field() {
  python3 -c '
import re, sys
text = sys.stdin.read()
m = re.search(re.escape(sys.argv[1]) + r":?\s+(\d+)", text)
print(m.group(1) if m else 0)' "$1"
}

build_dedup() {
  local name=real_dedup pool=lamzr_dedup
  mapfile -t imgs < <(make_images 1 128M)
  create_pool "$pool" "${imgs[@]}"
  sudo zfs create -o mountpoint=/dd -o dedup=on -o checksum=sha256 "$pool/dd"
  sudo chmod 777 "$ALTROOT/dd"
  random_file 1048576 "$ALTROOT/dd/a"
  cp "$ALTROOT/dd/a" "$ALTROOT/dd/b"
  cp "$ALTROOT/dd/a" "$ALTROOT/dd/c"
  random_file 524288 "$ALTROOT/dd/unique"
  hash_tree "$ALTROOT/dd" "$WORK/$name.hashes"
  record_contents "$name" /dd "$ALTROOT/dd"
  sudo zpool sync "$pool"
  mkdir -p "$TRANS/$name.zdb"
  live_zdb -ddddd "$pool/dd" > "$TRANS/$name.zdb/ddddd-dd.txt" 2>&1 || true
  live_zdb -DDD "$pool" > "$TRANS/$name.zdb/DDD-live.txt" 2>&1 || true
  python3 - "$WORK/$name.facts" "$(files_json "$WORK/$name.hashes" dd)" <<'PY'
import json, sys
json.dump({"topology": "single", "dataset": "dd", "files": json.loads(sys.argv[2])}, open(sys.argv[1], "w"))
PY
  ZDB_DATASETS="dd" finish "$name" "$pool" "$WORK/$name.facts" "${imgs[@]}"
}

# A small RAID-Z1 pool in four states, for label and destroyed-pool handling:
# Clean, zeroed first label (L0) of member 0, zeroed L0 and L1 of member 0
# (both front labels), and destroyed with `zpool destroy`. Each variant is a
# complete set of members; the first three differ only in the zeroed bytes.
build_label_cases() {
  local name=real_labels pool=lamzr_labels
  mapfile -t imgs < <(make_images 3 64M)
  create_pool "$pool" raidz1 "${imgs[@]}"
  sudo zfs create -o mountpoint=/lab -o compression=lz4 "$pool/lab"
  sudo zpool set bootfs="$pool/lab" "$pool"
  sudo chmod 777 "$ALTROOT/lab"
  pattern_file 3000000 "$ALTROOT/lab/pattern.bin"
  echo "labels case" > "$ALTROOT/lab/note.txt"
  ln -s /lab/note.txt "$ALTROOT/lab/link"
  record_contents "$name" /lab "$ALTROOT/lab"
  record_props "$name" "$pool"
  local guid; guid="$(sudo zpool get -H -o value guid "$pool")"
  sudo zpool sync "$pool"
  sudo zpool export "$pool"
  local dir; dir="$(member_dir "$name" "${imgs[@]}")"
  record_zdb "$name" "$pool" "$dir" lab
  save_variant "$name.clean" "${imgs[@]}"

  local v
  for v in l0zeroed l0l1zeroed; do
    mapfile -t cp_imgs < <(copy_images "$name.$v" "${imgs[@]}")
    local len=262144; [ "$v" = l0l1zeroed ] && len=524288
    dd if=/dev/zero of="${cp_imgs[0]}" bs=$len count=1 conv=notrunc status=none
    mkdir -p "$TRANS/$name.$v"
    for i in 0 1 2; do sudo zdb -l "${cp_imgs[$i]}" > "$TRANS/$name.$v/labels-m$i.txt" 2>&1 || true; done
    sudo zpool import -d "$(dirname "${cp_imgs[0]}")" > "$TRANS/$name.$v/zpool-import-list.txt" 2>&1 || true
    save_variant "$name.$v" "${cp_imgs[@]}"
  done

  sudo zpool import -d "$dir" -R "$ALTROOT" -o cachefile=none -N "$pool"
  sudo zpool destroy "$pool"
  mkdir -p "$TRANS/$name.destroyed"
  for i in 0 1 2; do sudo zdb -l "${imgs[$i]}" > "$TRANS/$name.destroyed/labels-m$i.txt" 2>&1 || true; done
  sudo zpool import -d "$dir" -D > "$TRANS/$name.destroyed/zpool-import-D-list.txt" 2>&1 || true
  sudo zpool import -d "$dir" > "$TRANS/$name.destroyed/zpool-import-list.txt" 2>&1 || true
  save_variant "$name.destroyed" "${imgs[@]}"
  python3 - "$FIX/$name.variants.json" "$name" "$pool" "$guid" <<'PY'
import json, sys
print(json.dumps({"name": sys.argv[2], "pool": sys.argv[3], "guid": sys.argv[4],
                  "variants": ["clean", "l0zeroed", "l0l1zeroed", "destroyed"]}), file=open(sys.argv[1], "w"))
PY
  echo "built $name variants (guid $guid)"
}

# copy_images <tag> <image...>: Copies into a directory of their own, printed.
copy_images() {
  local tag="$1"; shift
  mkdir -p "$WORK/copy-$tag"
  local img
  for img in "$@"; do cp --sparse=always "$img" "$WORK/copy-$tag/$(basename "$img")"; echo "$WORK/copy-$tag/$(basename "$img")"; done
}

# save_variant <tag> <image...>: zstd each member as <tag>.<index>.img.zst.
save_variant() {
  local tag="$1"; shift
  local idx=0 img
  for img in "$@"; do
    cp --sparse=always "$img" "$img.sparse"
    zstd -q -19 -f "$img.sparse" -o "$FIX/$tag.$idx.img.zst"
    idx=$((idx + 1))
  done
}

for b in ${BUILD:-raidz1_big spill_links pre_sa many_datasets big_directory dedup label_cases}; do
  "build_$b"
done

python3 - "$WORK"/real_*.entry.json > "$FIX/REAL-MANIFEST.json" <<'PY'
import json, sys
entries = [json.load(open(p)) for p in sys.argv[1:]]
print(json.dumps({"fixtures": entries}, indent=1))
PY
echo "wrote $FIX/REAL-MANIFEST.json"
