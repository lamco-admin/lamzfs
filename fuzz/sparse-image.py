#!/usr/bin/env python3
"""Converts a raw pool image into the sparse input the fuzz targets read.

Output: one size-class byte, then for each non-zero 4 KiB block its index as
4 bytes little-endian followed by the 4096 bytes. See src/lib.rs.
"""
import sys

# The fuzz run's -max_len. libFuzzer drops a longer input, so a seed past it
# would only slow every run down. Exit code 3 tells seed-corpus.sh to skip it.
MAX_INPUT = 8 * 1024 * 1024
SKIPPED = 3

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
    if len(out) + 1 > MAX_INPUT:
        print(f"{path}: {len(out) >> 20} MiB of non-zero blocks is over the "
              f"{MAX_INPUT >> 20} MiB fuzz input limit", file=sys.stderr)
        sys.exit(SKIPPED)
    if size_mib not in SIZES_MIB:
        # Not a skip: a fixture of a new size needs a class here and in
        # src/lib.rs, and failing is how the next person finds out.
        sys.exit(f"{path}: {size_mib} MiB is not one of {SIZES_MIB}")
    sys.stdout.buffer.write(bytes([SIZES_MIB.index(size_mib)]) + out)


if __name__ == "__main__":
    main(sys.argv[1])
