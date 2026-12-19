"""Tiny SVG mockup toolkit for the Rusty ASN.1 UI deck."""
import re, os, itertools
from xml.sax.saxutils import escape
from PIL import ImageFont

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
A = REPO + "/assets"
FONTS = {
    ("Inter", 400): A + "/fonts/Inter-Regular.ttf",
    ("Inter", 600): A + "/fonts/Inter-SemiBold.ttf",
    ("JetBrains Mono", 400): A + "/fonts/JetBrainsMono-Regular.ttf",
}
_fcache = {}
def font(family, weight):
    k = (family, weight if family == "Inter" else 400)
    if k not in _fcache:
        _fcache[k] = ImageFont.truetype(FONTS[k], 200)
    return _fcache[k]

def tw(t, size=13, weight=400, family="Inter"):
    return font(family, weight).getlength(t) * size / 200.0

def trunc(t, maxw, size=13, weight=400, family="Inter"):
    if tw(t, size, weight, family) <= maxw:
        return t
    while t and tw(t + "…", size, weight, family) > maxw:
        t = t[:-1]
    return t.rstrip() + "…"

PAT = dict(rust="#C8512B", steel="#4F74A8", verdigris="#2E937F", brass="#B98A26",
           bluing="#7461B5", teal="#237A8A", slate="#5E6B80", pewter="#8A93A3",
           crimson="#CF3A4C", iron="#1A1F29")

LIGHT = dict(
    dark=False, bg="#FFFFFF", side="#F3F5F8", tabbar="#E9EDF2", tab_active="#FFFFFF",
    title="#E3E7ED", border="#DCE1E8", border2="#CDD4DE", text="#1A1F29", text2="#5E6B80",
    muted="#8A93A3", icon="#3A4354", hover="#EEF1F5", sel=PAT["steel"], sel_text="#FFFFFF",
    navsel="#E3EAF4", btn="#EEF1F5", btn_border="#D3D9E2", field="#FFFFFF", field_border="#CDD4DE",
    status="#F3F5F8", tint_a=0.25, panel2="#F7F8FA", overlay="#1A1F29", overlay_a=0.28,
    code_bg="#F7F8FA", primary=PAT["rust"], primary_text="#FFFFFF", chip_bg="#EEF1F5",
    shadow="#1A1F29")
DARK = dict(
    dark=True, bg="#1A1F29", side="#151A22", tabbar="#12161D", tab_active="#1A1F29",
    title="#0F1218", border="#2B3240", border2="#384152", text="#E4E8EE", text2="#9AA4B4",
    muted="#6F7888", icon="#C9D0DA", hover="#222936", sel=PAT["steel"], sel_text="#FFFFFF",
    navsel="#26324A", btn="#252C39", btn_border="#343C4C", field="#12161D", field_border="#384152",
    status="#151A22", tint_a=0.35, panel2="#1E2430", overlay="#000000", overlay_a=0.45,
    code_bg="#151A22", primary=PAT["rust"], primary_text="#FFFFFF", chip_bg="#252C39",
    shadow="#000000")

_icon_cache = {}
_uid = itertools.count()

def _load_icon(path):
    if path not in _icon_cache:
        s = open(path).read()
        m = re.match(r"\s*<svg([^>]*)>(.*)</svg>\s*$", s, re.S)
        attrs, inner = m.group(1), m.group(2)
        vb = re.search(r'viewBox="([^"]*)"', attrs).group(1)
        keep = " ".join(re.findall(r'(?:fill|stroke|stroke-width|stroke-linecap|stroke-linejoin)="[^"]*"', attrs))
        _icon_cache[path] = (vb, keep, inner)
    return _icon_cache[path]

def icon_markup(path, x, y, size, color="#000000", opacity=None):
    vb, keep, inner = _load_icon(path)
    n = next(_uid)
    ids = re.findall(r'id="([^"]+)"', inner)
    for i in ids:
        inner = inner.replace(f'id="{i}"', f'id="{i}_{n}"').replace(f"url(#{i})", f"url(#{i}_{n})")
    op = f' opacity="{opacity}"' if opacity is not None else ""
    return (f'<svg x="{x:.2f}" y="{y:.2f}" width="{size}" height="{size if "0 0 320" not in vb else size}" '
            f'viewBox="{vb}" color="{color}" {keep}{op}>{inner}</svg>')

def ipath(kind, name):
    return f"{A}/icons/{kind}/{name}.svg"

FAMILY_ICON = {
    "seq": "sequence", "set": "set", "enc": "encapsulated", "ctx": "context", "app": "application",
    "priv": "private", "int": "integer", "enum": "enumerated", "bool": "boolean", "real": "real",
    "oid": "oid", "str": "string", "time": "time", "bits": "bit-string", "octets": "octet-string",
    "null": "null", "unk": "unknown", "bad": "malformed"}


class SVG:
    def __init__(self, w, h, T):
        self.w, self.h, self.T = w, h, T
        self.parts = []
        self.defs = []

    def add(self, s):
        self.parts.append(s)

    def rect(self, x, y, w, h, fill="none", stroke=None, sw=1, rx=0, op=None, dash=None, fop=None):
        s = f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="{rx}" fill="{fill}"'
        if fop is not None:
            s += f' fill-opacity="{fop}"'
        if stroke:
            s += f' stroke="{stroke}" stroke-width="{sw}"'
        if dash:
            s += f' stroke-dasharray="{dash}"'
        if op is not None:
            s += f' opacity="{op}"'
        self.add(s + "/>")

    def line(self, x1, y1, x2, y2, stroke, sw=1, dash=None, op=None):
        s = f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{sw}"'
        if dash:
            s += f' stroke-dasharray="{dash}"'
        if op is not None:
            s += f' opacity="{op}"'
        self.add(s + "/>")

    def circle(self, cx, cy, r, fill, stroke=None, sw=1, op=None):
        s = f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}"'
        if stroke:
            s += f' stroke="{stroke}" stroke-width="{sw}"'
        if op is not None:
            s += f' opacity="{op}"'
        self.add(s + "/>")

    def text(self, x, y, t, size=13, fill=None, weight=400, family="Inter", anchor="start", maxw=None, op=None, space=False):
        fill = fill or self.T["text"]
        if maxw is not None:
            t = trunc(t, maxw, size, weight, family)
        fam = "JetBrains Mono" if family.startswith("JetBrains") else "Inter"
        s = (f'<text x="{x:.2f}" y="{y:.2f}" font-family="{fam}" font-size="{size}" font-weight="{weight}" '
             f'fill="{fill}" text-anchor="{anchor}"')
        if op is not None:
            s += f' opacity="{op}"'
        if space:
            s += ' xml:space="preserve"'
        self.add(s + f">{escape(t)}</text>")
        return tw(t, size, weight, family)

    def tc(self, x, y, h, t, size=13, **kw):
        """text vertically centred in a band [y, y+h]"""
        return self.text(x, y + h / 2 + size * 0.36, t, size=size, **kw)

    def icon(self, kind, name, x, y, size, color=None, op=None):
        color = color or self.T["icon"]
        self.add(icon_markup(ipath(kind, name), x, y, size, color, op))

    def img(self, path, x, y, w, h, color=None):
        vb, keep, inner = _load_icon(path)
        n = next(_uid)
        for i in re.findall(r'id="([^"]+)"', inner):
            inner = inner.replace(f'id="{i}"', f'id="{i}_{n}"').replace(f"url(#{i})", f"url(#{i}_{n})")
        self.add(f'<svg x="{x}" y="{y}" width="{w}" height="{h}" viewBox="{vb}" color="{color or self.T["icon"]}" {keep}>{inner}</svg>')

    def shadow_def(self):
        if not any("id=\"sh\"" in d for d in self.defs):
            self.defs.append('<filter id="sh" x="-20%" y="-20%" width="140%" height="160%"><feDropShadow dx="0" dy="8" stdDeviation="14" flood-color="#000" flood-opacity="0.28"/></filter>')
            self.defs.append('<filter id="shs" x="-20%" y="-20%" width="140%" height="160%"><feDropShadow dx="0" dy="3" stdDeviation="5" flood-color="#000" flood-opacity="0.22"/></filter>')

    def render(self):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}">'
                f'<defs>{"".join(self.defs)}</defs>' + "\n".join(self.parts) + "</svg>")

    def save(self, path):
        with open(path, "w") as f:
            f.write(self.render())


# ---------- widgets ----------

def button(s, x, y, label, icon=None, primary=False, w=None, h=28, disabled=False, ghost=False):
    T = s.T
    tws = tw(label, 13, 600 if primary else 400) if label else 0
    w = w or (tws + 24 + (22 if icon else 0) - (8 if not label else 0))
    if not label and icon:
        w = w if w else h
    fill = T["primary"] if primary else (("none") if ghost else T["btn"])
    stroke = None if primary or ghost else T["btn_border"]
    s.rect(x, y, w, h, fill=fill, stroke=stroke, rx=6)
    fg = T["primary_text"] if primary else T["text"]
    op = 0.4 if disabled else None
    cx = x + 12
    if icon:
        if not label:
            s.icon("ui", icon, x + (w - 16) / 2, y + (h - 16) / 2, 16, fg if primary else T["icon"], op=op)
            return w
        s.icon("ui", icon, cx, y + (h - 16) / 2, 16, fg if primary else T["icon"], op=op)
        cx += 22
    s.tc(cx, y, h, label, 13, fill=fg, weight=600 if primary else 400, op=op)
    return w

def iconbtn(s, x, y, name, size=28, disabled=False, active=False):
    T = s.T
    if active:
        s.rect(x, y, size, size, fill=T["navsel"], rx=6)
    s.icon("ui", name, x + (size - 16) / 2, y + (size - 16) / 2, 16, T["icon"], op=0.35 if disabled else None)
    return size

def field(s, x, y, w, text="", placeholder="", h=28, icon=None, mono=False, focus=False, error=False):
    T = s.T
    stroke = PAT["crimson"] if error else (T["sel"] if focus else T["field_border"])
    s.rect(x, y, w, h, fill=T["field"], stroke=stroke, sw=1.5 if (focus or error) else 1, rx=6)
    tx = x + 10
    if icon:
        s.icon("ui", icon, x + 8, y + (h - 16) / 2, 16, T["muted"])
        tx += 20
    fam = "JetBrains Mono" if mono else "Inter"
    sz = 12.5 if mono else 13
    if text:
        wdt = s.tc(tx, y, h, text, sz, family=fam, maxw=w - (tx - x) - 10)
        if focus:
            cx = tx + wdt + 1.5
            s.line(cx, y + 7, cx, y + h - 7, T["text"], 1.2)
    elif placeholder:
        s.tc(tx, y, h, placeholder, 13, fill=T["muted"], maxw=w - (tx - x) - 10)
        if focus:
            s.line(tx, y + 7, tx, y + h - 7, T["text"], 1.2)

def segmented(s, x, y, items, active, h=28, icons=None):
    T = s.T
    ws = [tw(t, 13, 600) + 24 + (20 if icons else 0) for t in items]
    W = sum(ws) + 4
    s.rect(x, y, W, h, fill=T["btn"], stroke=T["btn_border"], rx=7)
    cx = x + 2
    for i, (t, w) in enumerate(zip(items, ws)):
        if i == active:
            s.rect(cx, y + 2, w, h - 4, fill=T["bg"] if not T["dark"] else "#343D4E", rx=5)
            if not T["dark"]:
                s.rect(cx, y + 2, w, h - 4, fill="none", stroke=T["border2"], rx=5)
        tx = cx + 12
        if icons:
            s.icon("ui", icons[i], tx, y + (h - 16) / 2, 16, T["icon"])
            tx += 20
        s.tc(tx, y, h, t, 13, weight=600 if i == active else 400, fill=T["text"] if i == active else T["text2"])
        cx += w
    return W

def chip(s, x, y, label, color=None, icon=None, h=22, kind="ui", fill=None, text_color=None):
    T = s.T
    w = tw(label, 12, 600) + 16 + (20 if icon else 0)
    s.rect(x, y, w, h, fill=fill or T["chip_bg"], rx=h / 2)
    tx = x + 8
    if icon:
        s.icon(kind, icon, x + 6, y + (h - 14) / 2, 14, color or T["icon"])
        tx += 20
    s.tc(tx, y, h, label, 12, weight=600, fill=text_color or color or T["text"])
    return w

def badge(s, x, y, label, color, h=20):
    w = tw(label, 11.5, 600) + 14
    s.rect(x, y, w, h, fill=color, rx=h / 2, fop=0.16 if not s.T["dark"] else 0.28)
    s.tc(x + 7, y, h, label, 11.5, weight=600, fill=color if not s.T["dark"] else lighten(color))
    return w

def lighten(hexc, f=0.35):
    r, g, b = int(hexc[1:3], 16), int(hexc[3:5], 16), int(hexc[5:7], 16)
    r, g, b = [int(c + (255 - c) * f) for c in (r, g, b)]
    return f"#{r:02X}{g:02X}{b:02X}"

def toggle(s, x, y, on):
    T = s.T
    s.rect(x, y, 34, 20, fill=T["sel"] if on else T["border2"], rx=10)
    s.circle(x + (24 if on else 10), y + 10, 7.5, "#FFFFFF")

def checkbox(s, x, y, on, label):
    T = s.T
    s.rect(x, y, 16, 16, fill=T["sel"] if on else T["field"], stroke=None if on else T["field_border"], rx=4)
    if on:
        s.icon("ui", "check", x + 1, y + 1, 14, "#FFFFFF")
    s.tc(x + 24, y - 2, 20, label, 13)


# ---------- window shell ----------
W, H = 1280, 828
TITLE_H, TAB_H, STATUS_H, SIDE_W = 28, 36, 24, 200
CY0 = TITLE_H + TAB_H
CY1 = H - STATUS_H

M1_NAV = [("Workbench", "nav-workbench"), ("Tools", "nav-tools"), ("Settings", "settings")]
M2_NAV = [("Workbench", "nav-workbench"), ("Certificates", "nav-certificates"), ("Validate", "nav-validate"),
          ("Tools", "nav-tools"), ("Settings", "settings")]
M3_NAV = [("Workbench", "nav-workbench"), ("Keys", "nav-keys"), ("Certificates", "nav-certificates"),
          ("Requests", "nav-requests"), ("CRLs", "nav-crls"), ("Templates", "nav-templates"),
          ("Validate", "nav-validate"), ("Tools", "nav-tools"), ("Settings", "settings")]

def window(T, nav="Workbench", nav_items=M1_NAV, tabs=None, active_tab=0, status_left="", status_right="",
           show_tabs=True, workspace=None):
    s = SVG(W, H, T)
    s.shadow_def()
    s.defs.append(f'<clipPath id="win"><rect x="0" y="0" width="{W}" height="{H}" rx="10"/></clipPath>')
    s.add('<g clip-path="url(#win)">')
    s.rect(0, 0, W, H, fill=T["bg"])
    # title bar
    s.rect(0, 0, W, TITLE_H, fill=T["title"])
    for i, c in enumerate(["#FF5F57", "#FEBC2E", "#28C840"]):
        s.circle(16 + i * 20, TITLE_H / 2, 6, c)
    s.tc(W / 2, 0, TITLE_H, "Rusty ASN.1", 12.5, fill=T["text2"], weight=600, anchor="middle")
    s.line(0, TITLE_H - 0.5, W, TITLE_H - 0.5, T["border"])
    # sidebar
    s.rect(0, TITLE_H, SIDE_W, CY1 - TITLE_H, fill=T["side"])
    s.line(SIDE_W - 0.5, TITLE_H, SIDE_W - 0.5, CY1, T["border"])
    s.img(A + "/brand/logo-mark.svg", 14, TITLE_H + 12, 30, 30)
    s.text(52, TITLE_H + 32, "Rusty ASN.1", 15, weight=600)
    ny = TITLE_H + 60
    if workspace:
        s.rect(12, ny, SIDE_W - 24, 40, fill=T["bg"] if not T["dark"] else T["hover"], stroke=T["border"], rx=8)
        s.text(24, ny + 16, "Workspace", 11, fill=T["muted"])
        s.text(24, ny + 32, workspace, 13, weight=600, maxw=130)
        s.icon("ui", "chevron-down", SIDE_W - 36, ny + 12, 16, T["muted"])
        ny += 52
    for label, ic in nav_items:
        act = label == nav
        if act:
            s.rect(10, ny, SIDE_W - 20, 34, fill=T["navsel"], rx=7)
        s.icon("ui", ic, 22, ny + 8, 18, PAT["steel"] if act and not T["dark"] else (lighten(PAT["steel"], .45) if act else T["icon"]))
        s.tc(50, ny, 34, label, 13.5, weight=600 if act else 400, fill=T["text"] if act else T["text2"])
        ny += 38
    # theme toggle at bottom
    by = CY1 - 48
    s.line(12, by - 10, SIDE_W - 12, by - 10, T["border"])
    s.rect(12, by, SIDE_W - 24, 32, fill=T["btn"], stroke=T["btn_border"], rx=8)
    half = (SIDE_W - 24 - 4) / 2
    ax = 14 if not T["dark"] else 14 + half
    s.rect(ax, by + 2, half, 28, fill=T["bg"] if not T["dark"] else "#343D4E", rx=6)
    s.icon("ui", "theme-light", 14 + 12, by + 8, 16, T["icon"])
    s.tc(14 + 34, by, 32, "Light", 12.5, fill=T["text"] if not T["dark"] else T["text2"], weight=600 if not T["dark"] else 400)
    s.icon("ui", "theme-dark", 14 + half + 12, by + 8, 16, T["icon"])
    s.tc(14 + half + 34, by, 32, "Dark", 12.5, fill=T["text"] if T["dark"] else T["text2"], weight=600 if T["dark"] else 400)
    # tab bar
    s.rect(SIDE_W, TITLE_H, W - SIDE_W, TAB_H, fill=T["tabbar"])
    s.line(SIDE_W, CY0 - 0.5, W, CY0 - 0.5, T["border"])
    if show_tabs and tabs is not None:
        tx = SIDE_W + 8
        for i, t in enumerate(tabs):
            name, dirty = (t if isinstance(t, tuple) else (t, False))
            wname = tw(name, 13, 600 if i == active_tab else 400)
            w = wname + 22 + 20 + 26 + (12 if dirty else 0)
            if i == active_tab:
                s.rect(tx, TITLE_H + 5, w, TAB_H - 5 + 1, fill=T["tab_active"], rx=7)
                s.rect(tx, CY0 - 6, w, 7, fill=T["tab_active"])
                s.line(tx, TITLE_H + 12, tx, CY0, T["border"]) if False else None
            s.icon("entity", "asn1-document", tx + 10, TITLE_H + 10, 18, T["icon"] if i == active_tab else T["muted"])
            s.tc(tx + 34, TITLE_H + 3, TAB_H - 3, name, 13, weight=600 if i == active_tab else 400,
                 fill=T["text"] if i == active_tab else T["text2"])
            cx = tx + 34 + wname + 6
            if dirty:
                s.circle(cx + 4, TITLE_H + 3 + (TAB_H - 3) / 2, 3.5, T["text2"] if not T["dark"] else T["text2"])
                cx += 12
            s.icon("ui", "close", cx + 2, TITLE_H + 3 + (TAB_H - 3) / 2 - 7, 14, T["muted"])
            tx += w + 4
        s.icon("ui", "plus", tx + 6, TITLE_H + 3 + (TAB_H - 3) / 2 - 8, 16, T["icon"])
    # command palette hint at right of tab bar
    hx = W - 148
    s.rect(hx, TITLE_H + 6, 136, 24, fill=T["bg"] if not T["dark"] else T["btn"], stroke=T["btn_border"], rx=6)
    s.icon("ui", "search", hx + 8, TITLE_H + 10, 16, T["muted"])
    s.tc(hx + 30, TITLE_H + 6, 24, "Commands", 12, fill=T["text2"])
    s.tc(hx + 126, TITLE_H + 6, 24, "⌘K", 11.5, fill=T["muted"], anchor="end", weight=600)
    # status bar
    s.rect(0, CY1, W, STATUS_H, fill=T["status"])
    s.line(0, CY1 + 0.5, W, CY1 + 0.5, T["border"])
    if status_left:
        s.tc(12, CY1, STATUS_H, status_left, 11.5, fill=T["text2"], family="JetBrains Mono")
    if status_right:
        s.tc(W - 12, CY1, STATUS_H, status_right, 12, fill=T["text2"], anchor="end")
    return s

def finish(s):
    T = s.T
    s.add("</g>")
    s.rect(0.5, 0.5, W - 1, H - 1, fill="none", stroke="#000" if T["dark"] else "#B8C0CC", rx=10, op=0.6 if T["dark"] else 1)
    return s
