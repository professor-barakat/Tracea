#!/usr/bin/env bash
# Rebuild datasets/curated from raw OTRF files fetched by fetch_otrf.sh. Output is byte-identical.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${OTRF_WORKDIR:-$ROOT/.raw}"
SD="$WORK/sd/datasets"
X="$WORK/unzipped"; mkdir -p "$X"
CUR="$ROOT/curated"
for day in day1 day2; do
  unzip -o -q "$SD/compound/apt29/$day/apt29_evals_${day}_manual.zip" -d "$X/apt29-$day"
  python3 -I "$ROOT/scripts/curate_otrf.py" windows "$X/apt29-$day"/*.json "$CUR/apt29-$day/windows.jsonl.gz"
  zdirs=()
  for z in "$SD/compound/apt29/$day/zeek/"*-zeek_logs.zip; do
    d="$X/zeek-$day-$(basename "$z" .zip)"; mkdir -p "$d"; unzip -o -q "$z" -d "$d"; zdirs+=("$d")
  done
  python3 -I "$ROOT/scripts/curate_otrf.py" zeek "${zdirs[@]}" "$CUR/apt29-$day/zeek.jsonl.gz"
done
python3 - "$ROOT/labels/atomic-metadata.json" <<'PY' | while IFS='|' read -r id path; do
import json, sys
for a in json.load(open(sys.argv[1])): print(a["dataset_id"] + "|" + a["upstream_path"])
PY
  d="$X/atomic/$id"; mkdir -p "$d"; unzip -o -q "$WORK/sd/$path" -d "$d"
  cat "$d"/*.json > "$d.all.json"
  python3 -I "$ROOT/scripts/curate_otrf.py" windows "$d.all.json" "$CUR/atomic/$id.jsonl.gz"
done
python3 -I "$ROOT/scripts/build_manifest.py"
