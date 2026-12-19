#!/usr/bin/env python3
"""Merge OID name tables into assets/data/oids.txt (dotted<TAB>name, sorted)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASN1VIEWER = ROOT / "ref/ASN1Viewer-main/ASN1Viewer.Core/files/Asn1Modules/oids.txt"
XCA = ROOT / "ref/xca-main/misc/oids.text"
OUT = ROOT / "assets/data/oids.txt"
DOTTED = re.compile(r"^\d+(\.\d+)*$")

entries = {}

for line in ASN1VIEWER.read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    parts = line.split(" ", 1)
    if len(parts) == 2 and DOTTED.match(parts[0]) and parts[1].strip():
        entries.setdefault(parts[0], parts[1].strip())

for line in XCA.read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^(\d+(?:\.\d+)*):\s*([^:\s]+):", line)
    if m and m.group(1) not in entries:
        entries[m.group(1)] = m.group(2)

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", encoding="utf-8", newline="\n") as f:
    for dotted in sorted(entries, key=lambda d: tuple(int(x) for x in d.split("."))):
        f.write(f"{dotted}\t{entries[dotted]}\n")
print(f"wrote {len(entries)} entries to {OUT}")
