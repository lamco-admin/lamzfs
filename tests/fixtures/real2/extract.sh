#!/bin/bash
# Copy the pools of the second real-pool batch that fit the fixture budget out
# of the batch's out/ directory, in the same layout, with pool.json cut down to
# the keys tests/real_pools2.rs reads. real_names keeps the rows of two of its
# ten datasets (the harness only walks datasets that have rows); the other
# eight are in the images and stay unchecked in the committed run.
# usage: extract.sh <batch out/ directory>
set -euo pipefail
src=${1:?batch out/ directory}
here=$(cd "$(dirname "$0")" && pwd)
for pool in real_names real_roles_cache real_zfs24_clone; do
  mkdir -p "$here/$pool/images" "$here/$pool/transcripts"
  cp "$src/$pool"/images/*.img.zst "$here/$pool/images/"
  for f in datasets.tsv zfs-list.txt contents.stat.tsv; do
    [ -f "$src/$pool/transcripts/$f" ] && cp "$src/$pool/transcripts/$f" "$here/$pool/transcripts/"
  done
  if [ "$pool" = real_names ]; then
    rg -a $'^[fl]\t/(cs_none|nfd)/' "$src/$pool/transcripts/contents.tsv" > "$here/$pool/transcripts/contents.tsv"
  else
    cp "$src/$pool/transcripts/contents.tsv" "$here/$pool/transcripts/"
  fi
  python3 -I - "$src/$pool/pool.json" "$here/$pool/pool.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
keep = {k: d[k] for k in ("name", "pool", "guid", "topology", "members", "facts") if k in d}
if d["name"] == "real_names":
    keep["read_every"] = 25
json.dump(keep, open(sys.argv[2], "w"), indent=1)
PY
done
