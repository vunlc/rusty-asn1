"""Minimal DER walker for realistic mockup content (read-only use of sample files)."""
import base64, re

UNIV = {1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL", 6: "OBJECT IDENTIFIER",
        10: "ENUMERATED", 12: "UTF8String", 16: "SEQUENCE", 17: "SET", 19: "PrintableString", 20: "T61String",
        22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 30: "BMPString"}
FAM = {1: "bool", 2: "int", 3: "bits", 4: "octets", 5: "null", 6: "oid", 10: "enum", 12: "str", 16: "seq",
       17: "set", 19: "str", 20: "str", 22: "str", 23: "time", 24: "time", 30: "str"}
OIDS = {"1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.1": "rsaEncryption",
        "2.5.4.3": "commonName", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption"}


def load_pem(path):
    t = open(path).read()
    b64 = "".join(l for l in t.splitlines() if l and not l.startswith("-----"))
    return base64.b64decode(b64)


class Node:
    def __init__(s, **k):
        s.__dict__.update(k)
        s.children = []


def parse(b, start=0, end=None, depth=0, parent=None):
    end = len(b) if end is None else end
    out = []
    i = start
    while i < end:
        t = b[i]
        cls = t >> 6
        cons = bool(t & 0x20)
        num = t & 0x1F
        j = i + 1
        L = b[j]; j += 1
        if L & 0x80:
            n = L & 0x7F
            L = int.from_bytes(b[j:j + n], "big"); j += n
        n = Node(start=i, tag=t, cls=cls, cons=cons, num=num, hl=j - i, cs=j, ce=j + L, end=j + L,
                 depth=depth, parent=parent, enc=False)
        if cons:
            n.children = parse(b, j, j + L, depth + 1, n)
        elif cls == 0 and num == 3 and L > 2 and b[j + 1] == 0x30:
            n.enc = True
            n.children = parse(b, j + 1, j + L, depth + 1, n)
        out.append(n)
        i = j + L
    return out


def oid_str(c):
    first = c[0]
    arcs = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    v = 0
    for x in c[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(v); v = 0
    return ".".join(map(str, arcs))


def name(n):
    if n.cls == 2:
        return f"[{n.num}]"
    if n.cls == 0:
        return UNIV.get(n.num, f"UNIVERSAL {n.num}")
    return "?"


def family(n):
    if n.enc:
        return "enc"
    if n.cls == 2:
        return "ctx"
    return FAM.get(n.num, "unk")


def preview(n, b, iso=False):
    c = b[n.cs:n.ce]
    if n.cons:
        return ""
    if n.cls == 0:
        if n.num == 2:
            return str(int.from_bytes(c, "big", signed=True))
        if n.num == 6:
            d = oid_str(c)
            return f"{d} {OIDS[d]}" if d in OIDS else d
        if n.num == 5:
            return ""
        if n.num in (19, 12, 22):
            return c.decode("latin-1")
        if n.num == 23:
            s = c.decode()
            yy = int(s[:2]); y = 2000 + yy if yy < 50 else 1900 + yy
            return f"{y}-{s[2:4]}-{s[4:6]} {s[6:8]}:{s[8:10]}:{s[10:12]} UTC"
        if n.num == 24:
            s = c.decode()
            return f"{s[:4]}-{s[4:6]}-{s[6:8]} {s[8:10]}:{s[10:12]}:{s[12:14]} UTC"
        if n.num == 3:
            if n.enc:
                return f"({len(c) - 1} bytes) encapsulated"
            return f"({c[0]} unused bits) " + c[1:].hex().upper()
    return c.hex().upper()


def flat(nodes):
    for n in nodes:
        yield n
        yield from flat(n.children)


def path_of(n):
    p = []
    while n.parent is not None:
        p.append(n.parent.children.index(n))
        n = n.parent
    return tuple(reversed(p))
