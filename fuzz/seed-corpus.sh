#!/bin/sh
# Seeds the import, walk and link corpora from the single-member pool fixtures, as
# sparse inputs (see src/lib.rs). Needs zstd and python3. Safe to rerun.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
fixtures="$here/../tests/fixtures"
work=$(mktemp -d -p "${TMPDIR:-/var/tmp}")
trap 'rm -rf "$work"' EXIT

mkdir -p "$here/corpus/import" "$here/corpus/walk" "$here/corpus/link"
for name in single_off single_lz4 single_gzip single_lzjb single_zstd blake3_boot \
    sha512_boot gang_blocks longname ubuntu_bpool ubuntu_rpool \
    real_spill_links real_pre_sa real_many_datasets real_big_directory real_dedup; do
    if [ ! -f "$here/corpus/import/$name" ]; then
        zstd -d -q -f "$fixtures/$name.0.img.zst" -o "$work/$name.img"
        python3 "$here/sparse-image.py" "$work/$name.img" > "$here/corpus/import/$name"
        rm -f "$work/$name.img"
    fi
    for target in walk link; do
        cp -n "$here/corpus/import/$name" "$here/corpus/$target/$name"
    done
done

# Inputs that once crashed a target, replayed first by every run.
for dir in "$here"/regression/*/; do
    [ -d "$dir" ] || continue
    target=$(basename "$dir")
    mkdir -p "$here/corpus/$target"
    cp -n "$dir"* "$here/corpus/$target/" || true
done
