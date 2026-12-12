#!/usr/bin/env python3
"""Fail (exit 1) if any file in the frozen test split changed since the manifest was written (SOC-02)."""
import hashlib, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
m = json.load(open(os.path.join(ROOT, "splits/manifest.json")))
bad = []
for inc in m["incidents"]:
    if inc["split"] != "test":
        continue
    for f in inc["files"]:
        p = os.path.join(ROOT, f["path"])
        h = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else "missing"
        if h != f["sha256"]:
            bad.append(f["path"])
keys = [i["incident_key"] for i in m["incidents"]]
if len(keys) != len(set(keys)):
    bad.append("duplicate incident across splits")
if bad:
    print("Frozen test split changed:", *bad, sep="\n  ")
    sys.exit(1)
print(f"test split intact ({m['counts'].get('test', 0)} incidents)")
