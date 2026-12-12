#!/usr/bin/env python3
"""Curate OTRF Security-Datasets (MIT) into the TRACEA demo/evaluation slice.

Raw OTRF host exports are huge (APT29 day 2 is 1.7 GB) and mostly noise for
correlation (image loads, registry reads, handle operations). This script keeps
the event types that TRACEA's normalizers, rules and graph actually use, and
drops the pre-rendered `Message` field (every value in it is also present as a
structured field). The transform is deterministic, so anyone can rebuild the
slice from the original files and get identical output (see manifest checksums).

Usage:
  python3 -I curate_otrf.py windows <in.json> <out.jsonl.gz>
  python3 -I curate_otrf.py zeek <zeek_dir> [<zeek_dir> ...] <out.jsonl.gz>
"""
from __future__ import annotations

import gzip
import json
import os
import re
import sys

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = {"Security", "security"}
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
WMI = "Microsoft-Windows-WMI-Activity/Operational"

SYSMON_KEEP_ALL = {1, 2, 3, 6, 8, 9, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26}
SECURITY_KEEP = {
    1102, 4624, 4625, 4647, 4648, 4661, 4662, 4672, 4688, 4697, 4698, 4699, 4702,
    4719, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4738, 4740,
    4756, 4757, 4764, 4765, 4766, 4768, 4769, 4771, 4776, 4781, 4794, 5136, 5140,
    5145,
}
SYSTEM_KEEP = {7045, 7036, 104}
POWERSHELL_KEEP = {4104}

FILE_PATH_RE = re.compile(
    r"(\\temp\\|\\programdata\\|\\users\\|\\appdata\\|\\windows\\tasks\\|"
    r"\.(ps1|exe|dll|scr|zip|rar|7z|bat|vbs|hta|lnk|dmp|kirbi)$)",
    re.I,
)
REG_KEY_RE = re.compile(
    r"(\\run(once)?\\|\\javasoft|ms-settings|\\shell\\open\\command|image file execution|"
    r"\\services\\|\\winlogon\\|\\policies\\|\\folder\\shell|appinit|\\lsa\\|wdigest|"
    r"\\silentprocessexit|\\environment\\)",
    re.I,
)
LOOPBACK = {"::1", "127.0.0.1", "-", "", None}
MAX_SCRIPT_BLOCK = 4000
DROP_FIELDS = {"Message", "port", "tags", "@version", "host", "SourceModuleName", "SourceModuleType"}


def keep_windows(e: dict) -> bool:
    ch, eid = e.get("Channel"), e.get("EventID")
    if ch == SYSMON:
        if eid in SYSMON_KEEP_ALL:
            return True
        if eid == 10:  # process access: only credential-store targets
            return str(e.get("TargetImage", "")).lower().endswith("\\lsass.exe")
        if eid == 11:
            return bool(FILE_PATH_RE.search(str(e.get("TargetFilename", ""))))
        if eid in (12, 13, 14):
            return bool(REG_KEY_RE.search(str(e.get("TargetObject", ""))))
        return False
    if ch in SECURITY:
        if eid not in SECURITY_KEEP:
            return False
        if eid in (4624, 4625, 4634):
            user = str(e.get("TargetUserName", ""))
            if user.endswith("$") and e.get("IpAddress") in LOOPBACK:
                return False  # local machine-account noise
            if str(e.get("LogonType")) in ("5",):  # service logons
                return False
        if eid == 4672 and str(e.get("SubjectUserName", "")).endswith("$"):
            return False
        if eid == 5145:
            return str(e.get("ShareName", "")).upper().endswith(("ADMIN$", "C$"))
        return True
    if ch == "System":
        return eid in SYSTEM_KEEP
    if ch == POWERSHELL:
        return eid in POWERSHELL_KEEP
    if ch == WMI:
        return eid in (5857, 5858, 5859, 5860, 5861)
    if ch and "TerminalServices" in ch:
        return True
    return False


def slim(e: dict) -> dict:
    out = {k: v for k, v in e.items() if k not in DROP_FIELDS}
    sbt = out.get("ScriptBlockText")
    if isinstance(sbt, str) and len(sbt) > MAX_SCRIPT_BLOCK:
        out["ScriptBlockText"] = sbt[:MAX_SCRIPT_BLOCK]
        out["_tracea_truncated"] = True
    return out


def curate_windows(src: str, dst: str) -> tuple[int, int]:
    seen = kept = 0
    rows = []
    with open(src, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            seen += 1
            if keep_windows(e):
                kept += 1
                rows.append(slim(e))
    rows.sort(key=lambda r: (r.get("@timestamp") or "", r.get("Hostname") or "", r.get("RecordNumber") or 0))
    write_jsonl_gz(rows, dst)
    return seen, kept


ZEEK_STREAMS = {"conn", "dns", "http", "kerberos", "smb_mapping", "smb_files", "dce_rpc", "notice", "files", "pe", "ssl", "x509", "ntlm", "rdp"}


def curate_zeek(dirs: list[str], dst: str) -> tuple[int, int]:
    seen = kept = 0
    rows = []
    for d in dirs:
        sensor = os.path.basename(d.rstrip("/")).split("-zeek")[0]
        for name in sorted(os.listdir(d)):
            stream = name.rsplit(".", 1)[0]
            if stream not in ZEEK_STREAMS:
                continue
            with open(os.path.join(d, name), encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        e = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    seen += 1
                    e.setdefault("@stream", stream)
                    e["_sensor"] = sensor
                    kept += 1
                    rows.append(e)
    rows.sort(key=lambda r: (r.get("ts") or 0, r.get("uid") or ""))
    write_jsonl_gz(rows, dst)
    return seen, kept


def write_jsonl_gz(rows: list[dict], dst: str) -> None:
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    # mtime=0 keeps the gzip byte-identical between runs
    with open(dst, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        for r in rows:
            gz.write((json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    kind = argv[1]
    if kind == "windows":
        seen, kept = curate_windows(argv[2], argv[3])
    elif kind == "zeek":
        seen, kept = curate_zeek(argv[2:-1], argv[-1])
    else:
        print(__doc__)
        return 2
    print(json.dumps({"kind": kind, "seen": seen, "kept": kept, "out": argv[-1]}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
