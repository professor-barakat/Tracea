#!/usr/bin/env python3
"""Build datasets/splits/manifest.json (SOC-02): incident-level split + checksums.

Rules (docs/testing/dataset-split.md):
- One labeled incident = one APT29 day or one OTRF atomic dataset.
- Atomic incidents are stratified by ATT&CK category and assigned in a fixed
  repeating pattern (train, train, train, validation, test) after sorting by id,
  which gives ~60/20/20 with every category represented in each split.
- APT29 day 1 is the development scenario (train); APT29 day 2 is held out (test).
- The test split is frozen: its file checksums are recorded and CI fails if a
  test file changes (scripts/check_test_freeze.py).
"""
import hashlib
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERN = ["train", "train", "train", "validation", "test"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    atomic = json.load(open(os.path.join(ROOT, "labels/atomic-metadata.json")))
    apt = json.load(open(os.path.join(ROOT, "labels/apt29.json")))
    by_cat = defaultdict(list)
    for a in atomic:
        by_cat[a["category"]].append(a)
    incidents = []
    for cat in sorted(by_cat):
        for i, a in enumerate(sorted(by_cat[cat], key=lambda x: x["dataset_id"])):
            f = a["curated_file"]
            incidents.append({
                "incident_key": a["dataset_id"], "tenant": "theshire", "kind": "atomic",
                "category": cat, "split": PATTERN[i % len(PATTERN)],
                "techniques": sorted({m["technique"] for m in a["attack_mappings"]}),
                "files": [{"path": f, "sha256": sha256(os.path.join(ROOT, f))}],
            })
    for inc, split in zip(apt["incidents"], ["train", "test"]):
        techs = sorted({t for e in inc["key_events"] for t in e["techniques"]})
        incidents.append({
            "incident_key": inc["incident_key"], "tenant": inc["tenant"], "kind": "compound",
            "category": "multi_stage", "split": split, "techniques": techs,
            "files": [{"path": f, "sha256": sha256(os.path.join(ROOT, f))} for f in inc["curated_files"]],
        })
    counts = defaultdict(int)
    for i in incidents:
        counts[i["split"]] += 1
    manifest = {
        "version": "1.0.0",
        "frozen": {"test": True},
        "rule": "split by incident; test split untouched until week 8 (SOC-21)",
        "counts": dict(sorted(counts.items())),
        "incidents": incidents,
    }
    out = os.path.join(ROOT, "splits/manifest.json")
    with open(out, "w") as fh:
        json.dump(manifest, fh, indent=1)
        fh.write("\n")
    print(json.dumps(manifest["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
