#!/usr/bin/env python3
"""Merge OID name tables into assets/data/oids.txt (dotted<TAB>name, sorted).

The inputs live under `ref/`, which is not committed. Obtain them locally:
  ref/ASN1Viewer-main  the ASN1Viewer repository (its Asn1Modules/oids.txt,
                       itself derived from Peter Gutmann's dumpasn1.cfg)
  ref/xca-main         the XCA repository (misc/oids.text)
ASN1Viewer entries win over XCA entries for the same OID.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASN1VIEWER = ROOT / "ref/ASN1Viewer-main/ASN1Viewer.Core/files/Asn1Modules/oids.txt"
XCA = ROOT / "ref/xca-main/misc/oids.text"
OUT = ROOT / "assets/data/oids.txt"
DOTTED = re.compile(r"^\d+(\.\d+)*$")

entries = {}
# Per source: lines read (non-blank, non-comment), entries added, and lines
# skipped as duplicates of an earlier entry or as malformed.
stats = {"ASN1Viewer": [0, 0, 0, 0], "XCA": [0, 0, 0, 0]}  # read, added, dup, malformed

for line in ASN1VIEWER.read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    st = stats["ASN1Viewer"]
    st[0] += 1
    parts = line.split(" ", 1)
    if len(parts) == 2 and DOTTED.match(parts[0]) and parts[1].strip():
        if parts[0] in entries:
            st[2] += 1
        else:
            entries[parts[0]] = parts[1].strip()
            st[1] += 1
    else:
        st[3] += 1

for line in XCA.read_text(encoding="utf-8", errors="replace").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    st = stats["XCA"]
    st[0] += 1
    m = re.match(r"^(\d+(?:\.\d+)*):\s*([^:\s]+):", line)
    if not m:
        st[3] += 1
    elif m.group(1) in entries:
        st[2] += 1
    else:
        entries[m.group(1)] = m.group(2)
        st[1] += 1

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", encoding="utf-8", newline="\n") as f:
    for dotted in sorted(entries, key=lambda d: tuple(int(x) for x in d.split("."))):
        f.write(f"{dotted}\t{entries[dotted]}\n")
for name, (read, added, dup, bad) in stats.items():
    print(f"{name}: read {read}, added {added}, skipped {dup} duplicate and {bad} malformed")
print(f"wrote {len(entries)} entries to {OUT}")
