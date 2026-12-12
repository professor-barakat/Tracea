#!/usr/bin/env bash
# Fetch the raw OTRF Security-Datasets files used by TRACEA and rebuild the curated slice.
# Raw files are large (APT29 day 2 is 1.7 GB unzipped); the curated slice in git is enough to run TRACEA.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${OTRF_WORKDIR:-$ROOT/.raw}"
COMMIT="d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
mkdir -p "$WORK"
if [ ! -d "$WORK/sd/.git" ]; then
  git clone --filter=blob:none --no-checkout https://github.com/OTRF/Security-Datasets.git "$WORK/sd"
fi
cd "$WORK/sd"
git fetch --depth 1 origin "$COMMIT" || true
git checkout "$COMMIT" -- datasets/compound/apt29/day1/apt29_evals_day1_manual.zip \
  datasets/compound/apt29/day2/apt29_evals_day2_manual.zip \
  datasets/compound/apt29/day1/zeek datasets/compound/apt29/day2/zeek datasets/atomic/_metadata
python3 - "$ROOT/labels/atomic-metadata.json" > "$WORK/atomic_paths.txt" <<'PY'
import json, sys
print("\n".join(a["upstream_path"] for a in json.load(open(sys.argv[1]))))
PY
xargs -a "$WORK/atomic_paths.txt" git checkout "$COMMIT" --
echo "Raw files are in $WORK/sd. Rebuild the slice with datasets/scripts/rebuild_curated.sh"
