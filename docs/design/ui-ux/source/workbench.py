from mock import *
import der

CERT = der.load_pem(A + "/samples/X509.cer")
ROOTS = der.parse(CERT)
LABELS = {
    (0,): "tbsCertificate", (0, 0): "version", (0, 1): "serialNumber", (0, 2): "signature",
    (0, 2, 0): "algorithm", (0, 2, 1): "parameters", (0, 3): "issuer", (0, 3, 0, 0, 0): "type",
    (0, 3, 0, 0, 1): "value", (0, 4): "validity", (0, 4, 0): "notBefore", (0, 4, 1): "notAfter",
    (0, 5): "subject", (0, 5, 0, 0, 0): "type", (0, 5, 0, 0, 1): "value", (0, 6): "subjectPublicKeyInfo",
    (0, 6, 0): "algorithm", (0, 6, 0, 0): "algorithm", (0, 6, 0, 1): "parameters", (0, 6, 1): "subjectPublicKey",
    (1,): "signatureAlgorithm", (1, 0): "algorithm", (1, 1): "parameters", (2,): "signatureValue"}
DEFAULT_EXP = {(), (0,), (0, 0), (0, 2), (0, 3), (0, 3, 0), (0, 3, 0, 0), (0, 4), (0, 6), (0, 6, 1), (0, 6, 1, 0)}

def node_by_path(p):
    n = ROOTS[0]
    for i in p:
        n = n.children[i]
    return n

def label_path(p):
    out = []
    for k in range(1, len(p) + 1):
        if p[:k] in LABELS:
            out.append(LABELS[p[:k]])
    return ".".join(out)

def visible(expanded):
    rows = []
    def walk(n):
        p = der.path_of(n)
        rows.append(n)
        if p in expanded:
            for c in n.children:
                walk(c)
    walk(ROOTS[0])
    return rows

TREE_X0, TREE_X1 = SIDE_W, 744
TB_H = 44
ROW_H = 22

def doc_toolbar(s, view=0, search="", hits=None, dirty=False, can_undo=False, schema="Certificate", x1=W):
    T = s.T
    y = CY0
    s.rect(SIDE_W, y, x1 - SIDE_W, TB_H, fill=T["bg"])
    s.line(SIDE_W, y + TB_H - 0.5, x1, y + TB_H - 0.5, T["border"])
    x = SIDE_W + 12
    x += segmented(s, x, y + 8, ["Structure", "Input text"], view) + 12
    field(s, x, y + 8, 230, search, "Search tags, values, OIDs", icon="search", focus=bool(search))
    x += 238
    if hits:
        s.tc(x, y + 8, 28, hits, 12.5, fill=T["text2"])
        x += tw(hits, 12.5) + 10
    x += 2
    for ic in ["expand-all", "collapse-all", "filter"]:
        iconbtn(s, x, y + 8, ic); x += 30
    x += 8
    if schema:
        chip(s, x, y + 11, schema, color=PAT["teal"] if not T["dark"] else lighten(PAT["teal"], .4),
             icon="schema-modules")
    rx = x1 - 12
    for ic, dis in [("more", False), ("save", not dirty), ("redo", True), ("undo", not can_undo)][::1]:
        rx -= 28
        iconbtn(s, rx, y + 8, ic, disabled=dis)
        rx -= 2
    s.line(rx - 4, y + 12, rx - 4, y + 32, T["border"])

def tree(s, expanded, selected=None, x0=TREE_X0, x1=TREE_X1, y0=None, y1=CY1, labels=True, rows=None,
         malformed=None, highlight=None, overrides=None, data=None):
    T = s.T
    y = y0 if y0 is not None else CY0 + TB_H
    s.rect(x0, y, x1 - x0, y1 - y, fill=T["bg"])
    # column header
    s.rect(x0, y, x1 - x0, 24, fill=T["panel2"])
    s.line(x0, y + 23.5, x1, y + 23.5, T["border"])
    s.tc(x0 + 14, y, 24, "Element", 11.5, fill=T["muted"], weight=600)
    s.tc(x1 - 76, y, 24, "Offset", 11.5, fill=T["muted"], weight=600, anchor="end")
    s.tc(x1 - 14, y, 24, "Length", 11.5, fill=T["muted"], weight=600, anchor="end")
    y += 28
    rows = rows or visible(expanded)
    for n in rows:
        if y + ROW_H > y1:
            break
        p = der.path_of(n)
        sel = p == selected
        if sel:
            s.rect(x0 + 4, y, x1 - x0 - 8, ROW_H, fill=T["sel"], rx=4)
        elif highlight and p in highlight:
            s.rect(x0 + 4, y, x1 - x0 - 8, ROW_H, fill=highlight[p], rx=4, fop=0.18 if not T["dark"] else 0.3)
        fg = T["sel_text"] if sel else T["text"]
        fg2 = "#DCE5F2" if sel else T["text2"]
        fgm = "#C9D6EA" if sel else T["muted"]
        x = x0 + 10 + 16 * n.depth
        if n.children:
            s.icon("ui", "chevron-down" if p in expanded else "chevron-right", x, y + 4, 14, fgm)
        x += 16
        fam = "bad" if (malformed and p in malformed) else der.family(n)
        s.icon("node", FAMILY_ICON[fam], x, y + 3, 16)
        x += 22
        x += s.tc(x, y, ROW_H, der.name(n), 13, fill=fg, weight=600 if n.cons else 400) + 8
        if labels and p in LABELS:
            x += s.tc(x, y, ROW_H, LABELS[p], 13, fill=fg2) + 10
        lim = x1 - 130
        if malformed and p in malformed:
            s.tc(x, y, ROW_H, malformed[p], 12.5, fill="#FFFFFF" if sel else PAT["crimson"], maxw=lim - x)
        else:
            pv = (overrides or {}).get(p) if overrides and p in overrides else der.preview(n, data or CERT)
            if pv and x < lim - 20:
                s.tc(x, y, ROW_H, pv, 12.5, fill=fg, maxw=lim - x, family="JetBrains Mono" if n.num in (2, 3) and n.cls == 0 else "Inter")
        s.tc(x1 - 76, y, ROW_H, f"@0x{n.start:X}", 11.5, fill=fgm, anchor="end", family="JetBrains Mono")
        s.tc(x1 - 14, y, ROW_H, f"len {n.ce - n.cs}", 11.5, fill=fgm, anchor="end", family="JetBrains Mono")
        y += ROW_H

def hex_view(s, x0, y0, x1, y1, data, sel_node=None, first_row=0, title=True):
    T = s.T
    s.rect(x0, y0, x1 - x0, y1 - y0, fill=T["bg"])
    y = y0
    if title:
        s.rect(x0, y, x1 - x0, 30, fill=T["panel2"])
        s.line(x0, y + 29.5, x1, y + 29.5, T["border"])
        s.icon("ui", "hex-view", x0 + 12, y + 7, 16, T["icon"])
        s.tc(x0 + 34, y, 30, "Hex", 12.5, weight=600)
        lx = x1 - 12
        for lab, c in [("Value", PAT["verdigris"]), ("Length", PAT["steel"]), ("Tag", PAT["rust"])]:
            wl = tw(lab, 11.5)
            lx -= wl
            s.tc(lx, y, 30, lab, 11.5, fill=T["text2"])
            s.rect(lx - 16, y + 10, 11, 11, fill=c, rx=2, fop=0.25 if not T["dark"] else 0.35)
            s.rect(lx - 16, y + 10, 11, 11, fill="none", stroke=c, rx=2)
            lx -= 30
        y += 30
    fs = 11
    cw = 6.6
    ox = x0 + 12
    hx = ox + cw * 9.5
    ax = hx + cw * (16 * 3 + 1.5)
    y += 8
    s.tc(ox, y, 18, "Offset", 11, fill=T["muted"], weight=600)
    for i in range(16):
        gx = hx + cw * (i * 3 + (1 if i >= 8 else 0))
        s.tc(gx, y, 18, f"{i:X}", fs, fill=T["muted"], family="JetBrains Mono")
    s.tc(ax, y, 18, "ASCII", 11, fill=T["muted"], weight=600)
    y += 22
    s.line(hx - cw, y0 + (38 if title else 8), hx - cw, y1 - 6, T["border"])
    s.line(ax - cw, y0 + (38 if title else 8), ax - cw, y1 - 6, T["border"])
    rh = 19
    r = first_row
    tag = rng = val = range(0)
    if sel_node is not None:
        n = sel_node
        tag = range(n.start, n.start + 1)
        rng = range(n.start + 1, n.cs)
        val = range(n.cs, n.ce)
    while y + rh <= y1 - 4 and r * 16 < len(data):
        s.tc(ox, y, rh, f"{r * 16:08X}", fs, fill=T["muted"], family="JetBrains Mono")
        for i in range(16):
            o = r * 16 + i
            if o >= len(data):
                break
            gx = hx + cw * (i * 3 + (1 if i >= 8 else 0))
            col = None
            if o in tag: col = PAT["rust"]
            elif o in rng: col = PAT["steel"]
            elif o in val: col = PAT["verdigris"]
            if col:
                ext = cw if (o + 1 in val or o + 1 in rng or o + 1 in tag) and i not in (7, 15) else 0
                s.rect(gx - 2, y + 1, cw * 2 + 4 + ext - (4 if ext else 0), rh - 2, fill=col, fop=T["tint_a"], rx=2)
                s.rect(ax + cw * i, y + 1, cw, rh - 2, fill=col, fop=T["tint_a"])
            s.tc(gx, y, rh, f"{data[o]:02X}", fs, fill=T["text"], family="JetBrains Mono")
            ch = chr(data[o]) if 0x20 <= data[o] < 0x7F else "."
            s.tc(ax + cw * i, y, rh, ch, fs, fill=T["text2"], family="JetBrains Mono", space=True)
        y += rh
        r += 1

def details_header(s, x0, y, x1, n, p, title_extra=None):
    T = s.T
    s.icon("node", FAMILY_ICON[der.family(n)], x0 + 16, y + 16, 20)
    s.text(x0 + 44, y + 31, der.name(n), 16, weight=600)
    lp = label_path(p)
    if lp:
        s.text(x0 + 44 + tw(der.name(n), 16, 600) + 10, y + 31, lp, 13, fill=T["text2"], family="JetBrains Mono")
    y += 46
    cx = x0 + 16
    for k, v in [("Tag", f"0x{n.tag:02X}"), ("Len", f"{n.ce - n.cs}"), ("Offset", f"0x{n.start:04X}"), ("Depth", f"{n.depth}")]:
        cx += s.text(cx, y + 14, k, 12, fill=T["muted"]) + 6
        cx += s.text(cx, y + 14, v, 12, fill=T["text"], family="JetBrains Mono") + 18
    return y + 28

def details_time(s, x0, y0, x1, y1, p, date="2007-01-12", time="23:12:34", raw="070112231234Z", dirty=False):
    T = s.T
    n = node_by_path(p)
    s.rect(x0, y0, x1 - x0, y1 - y0, fill=T["bg"])
    y = details_header(s, x0, y0 + 4, x1, n, p)
    s.line(x0 + 16, y, x1 - 16, y, T["border"])
    y += 14
    s.text(x0 + 16, y + 12, "Value", 12.5, weight=600)
    y += 24
    s.text(x0 + 16, y + 12, "Date", 12, fill=T["text2"])
    s.text(x0 + 186, y + 12, "Time (UTC)", 12, fill=T["text2"])
    y += 20
    field(s, x0 + 16, y, 160, date, icon="calendar", mono=True)
    field(s, x0 + 186, y, 130, time, icon="clock", mono=True, focus=dirty)
    chip(s, x0 + 326, y + 3, "UTCTime", icon=None)
    y += 40
    s.text(x0 + 16, y + 10, f"Encoded as {raw}", 12, fill=T["text2"], family="JetBrains Mono")
    y += 28
    button(s, x0 + 16, y, "Apply", primary=True, disabled=not dirty)
    button(s, x0 + 16 + tw("Apply", 13, 600) + 34, y, "Revert", disabled=not dirty)

def workbench(T, selected=(0, 4, 0), expanded=DEFAULT_EXP, tabs=(("X509.cer", False), ("PKCS8_EC_PRIVATE.pem", False)),
              details=None, hex_first_row=0, dirty=False, status=True, overrides=None, after=None):
    n = node_by_path(selected) if selected is not None else None
    sl = f"{label_path(selected)}" if n else ""
    sr = (f"offset 0x{n.start:X} · header {n.cs - n.start} · content {n.ce - n.cs} · depth {n.depth} · PEM · {len(CERT)} bytes"
          if n else f"PEM · {len(CERT)} bytes")
    s = window(T, tabs=list(tabs), status_left=sl, status_right=sr)
    doc_toolbar(s, dirty=dirty, can_undo=dirty)
    tree(s, expanded, selected, overrides=overrides)
    # splitter + right column
    s.line(TREE_X1 + 0.5, CY0 + TB_H, TREE_X1 + 0.5, CY1, T["border"])
    hy1 = 470
    hex_view(s, TREE_X1 + 1, CY0 + TB_H, W, hy1, CERT, n, hex_first_row)
    s.line(TREE_X1, hy1 + 0.5, W, hy1 + 0.5, T["border"])
    s.rect(TREE_X1 + (W - TREE_X1) / 2 - 14, hy1 - 1.5, 28, 4, fill=T["border2"], rx=2)
    if details is None:
        details_time(s, TREE_X1 + 1, hy1 + 1, W, CY1, selected)
    else:
        details(s, TREE_X1 + 1, hy1 + 1, W, CY1)
    if after:
        after(s)
    return s
