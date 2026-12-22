#!/usr/bin/env python3
"""RAID-Z1 column vectors from a real exported pool, checked against zdb -R.

usage: raidz-vectors.py <member dir> <pool> <zdb transcript dir> <out.json>

Picks multi-sector data blocks from the saved `zdb -ddddd` listings (odd and
even mebibytes of the vdev), reads each with `zdb -R <vdev>:<offset>:<psize>:r`
(the data zdb reassembles) and rebuilds the same bytes from the member files
with the RAID-Z1 column map, with and without the swap of columns 0 and 1 that
real ZFS applies when bit 20 of the vdev offset is set. It also checks that
the parity column is the XOR of the data columns, which is what shows which
column holds parity.

Layout facts used (ashift 12, 3 members, one parity, members start data
after the 4 MiB label area):
  b = offset >> ashift; s = psize sectors; q = s // 2; r = s - 2q;
  bc = 0 if r == 0 else r + 1; first member f = b % 3; row offset o = (b // 3) << ashift;
  column c sits on member (f + c) % 3, at o plus one sector when f + c >= 3;
  column c holds q + (c < bc) sectors; column 0 is parity.
"""
import glob
import hashlib
import json
import re
import subprocess
import sys

LABEL_START = 4 << 20
ASHIFT = 12
SECTOR = 1 << ASHIFT
NCOLS = 3

member_dir, pool, tdir, out_path = sys.argv[1:5]
members = sorted(glob.glob(member_dir + "/*"))
assert len(members) == NCOLS, members
data = [open(m, "rb") for m in members]


def read_member(idx, off, length):
    data[idx].seek(LABEL_START + off)
    return data[idx].read(length)


def column_map(offset, psize):
    b = offset >> ASHIFT
    s = (psize + SECTOR - 1) >> ASHIFT
    q, r = divmod(s, NCOLS - 1)
    bc = 0 if r == 0 else r + 1
    acols = bc if q == 0 else NCOLS
    f = b % NCOLS
    o = (b // NCOLS) << ASHIFT
    cols = []
    for c in range(acols):
        col = f + c
        coff = o
        if col >= NCOLS:
            col -= NCOLS
            coff += SECTOR
        cols.append({"member": col, "offset": coff, "size": (q + (1 if c < bc else 0)) << ASHIFT})
    return cols


def swapped(cols):
    out = [dict(c) for c in cols]
    out[0]["member"], out[0]["offset"], out[1]["member"], out[1]["offset"] = (
        cols[1]["member"], cols[1]["offset"], cols[0]["member"], cols[0]["offset"])
    return out


def xor_all(chunks, size):
    acc = bytearray(size)
    for ch in chunks:
        for i, byte in enumerate(ch):
            acc[i] ^= byte
    return bytes(acc)


def assemble(cols):
    raw = [read_member(c["member"], c["offset"], c["size"]) for c in cols]
    return raw, b"".join(raw[1:])


blocks = []
for path in sorted(glob.glob(tdir + "/ddddd-*.txt")):
    for line in open(path, errors="replace"):
        m = re.search(r"\bL0 0:([0-9a-f]+):([0-9a-f]+) ([0-9a-f]+)L/([0-9a-f]+)P\b", line)
        if not m:
            continue
        off, asize, lsize, psize = (int(x, 16) for x in m.groups())
        if psize < 2 * SECTOR or off == 0:
            continue
        blocks.append((path.split("ddddd-")[1][:-4], off, asize, psize))

picked = []
for odd in (0, 1):
    group = [b for b in blocks if ((b[1] >> 20) & 1) == odd]
    group.sort(key=lambda b: (b[3], b[1]))
    seen, chosen = set(), []
    for b in group:
        if b[3] not in seen:
            seen.add(b[3])
            chosen.append(b)
    for b in group:
        if len(chosen) >= 6:
            break
        if b not in chosen:
            chosen.append(b)
    picked += chosen[:6]

vectors = []
for ds, off, asize, psize in picked:
    cmd = ["sudo", "zdb", "-e", "-p", member_dir, "-R", pool, "0:%x:%x:r" % (off, psize)]
    got = subprocess.run(cmd, capture_output=True)
    plain = got.stdout[:psize]
    plain_cols = column_map(off, psize)
    raw_p, joined_p = assemble(plain_cols)
    sw_cols = swapped(plain_cols)
    raw_s, joined_s = assemble(sw_cols)
    odd = (off >> 20) & 1
    # Parity is the XOR of the data columns, zero padded to the parity length.
    def parity_holds(raw):
        return raw[0] == xor_all([c.ljust(len(raw[0]), b"\0") for c in raw[1:]], len(raw[0]))

    vectors.append({
        "dataset": ds,
        "vdev_offset": "0x%x" % off,
        "odd_mebibyte": bool(odd),
        "asize": "0x%x" % asize,
        "psize": "0x%x" % psize,
        "zdb_command": " ".join(cmd[1:]),
        "zdb_returned_bytes": len(got.stdout),
        "zdb_sha256": hashlib.sha256(plain).hexdigest(),
        "plain_map_matches_zdb": joined_p[:psize] == plain,
        "swapped_map_matches_zdb": joined_s[:psize] == plain,
        "parity_slot_is_xor_of_data_under": {
            "plain_map": parity_holds(raw_p),
            "swapped_map": parity_holds(raw_s),
        },
        "columns_plain_map": [
            dict(c, role="parity" if i == 0 else "data", member_file=members[c["member"]],
                 file_offset="0x%x" % (LABEL_START + c["offset"]), sha256=hashlib.sha256(raw_p[i]).hexdigest(),
                 head_hex=raw_p[i][:16].hex()) for i, c in enumerate(plain_cols)],
        "columns_swapped_map": [
            dict(c, role="parity" if i == 0 else "data", member_file=members[c["member"]],
                 file_offset="0x%x" % (LABEL_START + c["offset"]), sha256=hashlib.sha256(raw_s[i]).hexdigest(),
                 head_hex=raw_s[i][:16].hex()) for i, c in enumerate(sw_cols)],
    })

json.dump({"pool": pool, "ashift": ASHIFT, "members": 3, "label_area_bytes": LABEL_START,
           "note": "offset and size fields in the column lists are bytes after the 4 MiB label area",
           "vectors": vectors}, open(out_path, "w"), indent=1)
for v in vectors:
    print(v["dataset"], v["vdev_offset"], "odd" if v["odd_mebibyte"] else "even", v["psize"], "asize", v["asize"],
          "plain", v["plain_map_matches_zdb"], "swapped", v["swapped_map_matches_zdb"],
          "parity=xor(data):", v["parity_slot_is_xor_of_data_under"])
odd_ok = [v for v in vectors if v["odd_mebibyte"]]
even_ok = [v for v in vectors if not v["odd_mebibyte"]]
print("even: %d vectors, plain map matches %d, swapped %d" % (
    len(even_ok), sum(v["plain_map_matches_zdb"] for v in even_ok), sum(v["swapped_map_matches_zdb"] for v in even_ok)))
print("odd: %d vectors, plain map matches %d, swapped %d" % (
    len(odd_ok), sum(v["plain_map_matches_zdb"] for v in odd_ok), sum(v["swapped_map_matches_zdb"] for v in odd_ok)))
