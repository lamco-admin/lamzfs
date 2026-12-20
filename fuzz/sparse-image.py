#!/usr/bin/env python3
"""Converts a raw pool image into the sparse input the fuzz targets read.

Output: one size-class byte, then for each non-zero 4 KiB block its index as
4 bytes little-endian followed by the 4096 bytes. See src/lib.rs.
"""
import sys

BLOCK = 4096
SIZES_MIB = [128, 192, 256, 64]  # index = the class byte; keep in step with src/lib.rs


def main(path):
    size_mib = None
    out = bytearray()
    with open(path, "rb") as image:
        index = 0
        while True:
            block = image.read(BLOCK)
            if not block:
                break
            if any(block):
                out += index.to_bytes(4, "little") + block.ljust(BLOCK, b"\0")
            index += 1
    size_mib = index * BLOCK // (1 << 20)
    if size_mib not in SIZES_MIB:
        sys.exit(f"{path}: {size_mib} MiB is not one of {SIZES_MIB}")
    sys.stdout.buffer.write(bytes([SIZES_MIB.index(size_mib)]) + out)


if __name__ == "__main__":
    main(sys.argv[1])
