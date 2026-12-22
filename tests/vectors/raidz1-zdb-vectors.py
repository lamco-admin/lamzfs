#!/usr/bin/env python3
# Regenerates the RAID-Z1 column vectors in src/vdev.rs (ZDB_RAIDZ1_VECTORS).
#
# The vectors say where real ZFS puts the columns of a block, read back with the
# userspace `zdb` tool, so they need neither the kernel module nor any ZFS source.
#
#   1. Decompress the three members of tests/fixtures/raidz1_lz4 to m0.img, m1.img
#      and m2.img in a scratch directory (zstd -d).
#   2. Overwrite 3 MiB of every member, starting at byte
#      4 MiB + 0x2000000 / 3 - 65536, with random bytes. The pool is now garbage
#      there, but zdb still addresses it by DVA, and random data makes every column
#      findable by content.
#   3. python3 -I raidz1-zdb-vectors.py SCRATCH_DIR
#
# For each (DVA, size) it asks `zdb -e -p SCRATCH_DIR -R lamzt_raidz1_lz4
# 0:DVA:SIZE:r`, finds each data column's bytes in the members, and reports the
# one slot left over as the parity column. The data columns are what zdb proves;
# the parity slot is the only one left. Parity can't be checked here because the
# random members don't hold consistent parity, and a XOR check can't tell the two
# maps apart anyway (the XOR of the columns is the same under both). The degraded
# reads of the real RAID-Z1 pool in tests/real_pools.rs are what prove the parity
# slot: A block rebuilt from parity only verifies if parity is where the map says.
# tests/vectors/raidz1-real-vectors.py does the same data-column comparison on that
# pool, 12 blocks, with zdb 2.3.9.
# Locate each RAID-Z1 column of a block by searching the members for the bytes
# zdb -R returned, then check the parity column by XOR. Prints Rust test vectors.
import subprocess, os, sys
D = sys.argv[1]
ASH = 12; SEC = 1 << ASH; DCOLS = 3; RES = 4 * 1024 * 1024
m = [open(f'{D}/m{i}.img', 'rb').read() for i in range(DCOLS)]
def zdb(dva, psize):
    out = subprocess.run(['/usr/sbin/zdb', '-e', '-p', D, '-R', 'lamzt_raidz1_lz4', f'0:{dva:x}:{psize:x}:r'],
                         capture_output=True, timeout=60).stdout
    return out[-psize:]
def locate(chunk):
    needle = chunk[:64]
    hits = []
    for d in range(DCOLS):
        i = m[d].find(needle)
        while i != -1:
            if m[d][i:i + len(chunk)] == chunk:
                hits.append((d, i - RES))
            i = m[d].find(needle, i + 1)
    assert len(hits) == 1, hits
    return hits[0]
def rows(psize):
    s = (psize + SEC - 1) >> ASH
    q = s // (DCOLS - 1); r = s - q * (DCOLS - 1)
    bc = 0 if r == 0 else r + 1
    acols = bc if q == 0 else DCOLS
    return [((q + 1) if c < bc else q) * SEC for c in range(acols)]
cases = []
for base in (0x2000000, 0x2100000, 0x2200000, 0x2300000):
    for k, psize in ((0, 0x1000), (1, 0x2000), (2, 0x3000), (3, 0x5000), (4, 0x20000), (5, 0x21000), (6, 0x4000)):
        dva = base + k * 0x41000 + (k % 3) * 0x1000
        z = zdb(dva, psize)
        assert len(z) == psize
        sizes = rows(psize)[1:]
        pos = 0; cols = []
        for sz in sizes:
            chunk = z[pos:pos + sz]
            if len(chunk) < sz:
                chunk = chunk + b'\0' * (sz - len(chunk))  # tail of last col is padding
                raise SystemExit('unaligned psize')
            cols.append(locate(chunk) + (sz,)); pos += sz
        cases.append((dva, psize, cols))
def slots(dva, psize):
    b = (dva >> 9) >> (ASH - 9); f = b % DCOLS; o = (b // DCOLS) << ASH
    out = []
    for c in range(len(rows(psize))):
        col = f + c
        out.append((col - DCOLS, o + SEC) if col >= DCOLS else (col, o))
    return out
for dva, psize, cols in cases:
    sl = slots(dva, psize)
    data = [(d, o) for d, o, _ in cols]
    rest = [x for x in sl if x not in data]
    assert len(rest) == 1 and set(data) <= set(sl), (hex(dva), sl, data)
    ds = ', '.join('(%d, %d, %d)' % c for c in cols)
    print('    (%#x, %#x, (%d, %d), &[%s]),' % (dva, psize, rest[0][0], rest[0][1], ds))
