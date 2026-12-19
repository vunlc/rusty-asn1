import hashlib, base64, textwrap
from screens import screen
from mock import *
from workbench import *
import der


# ---------- extra widgets ----------

def dropdown(s, x, y, w, text, h=28, icon=None, label=None):
    T = s.T
    s.rect(x, y, w, h, fill=T["field"], stroke=T["field_border"], rx=6)
    tx = x + 10
    if icon:
        s.icon("ui", icon, x + 8, y + (h - 16) / 2, 16, T["icon"])
        tx += 22
    s.tc(tx, y, h, text, 13, maxw=w - (tx - x) - 30)
    s.icon("ui", "chevron-down", x + w - 24, y + (h - 16) / 2, 16, T["muted"])

def menu(s, x, y, items, w=250):
    """items: (label, icon, shortcut, disabled) or None for separator"""
    T = s.T
    h = sum(9 if it is None else 28 for it in items) + 10
    s.rect(x, y, w, h, fill=T["bg"] if not T["dark"] else "#232A37", stroke=T["border2"], rx=8, op=None)
    s.parts[-1] = s.parts[-1].replace("/>", ' filter="url(#sh)"/>')
    cy = y + 5
    for it in items:
        if it is None:
            s.line(x + 8, cy + 4.5, x + w - 8, cy + 4.5, T["border"])
            cy += 9
            continue
        lab, ic, sc, dis = (list(it) + [None, None, False])[:4]
        hov = lab.startswith("*")
        lab = lab.lstrip("*")
        if hov:
            s.rect(x + 5, cy, w - 10, 28, fill=T["sel"], rx=5)
        col = "#FFFFFF" if hov else T["text"]
        op = 0.4 if dis else None
        if ic:
            s.icon("ui", ic, x + 14, cy + 6, 16, "#FFFFFF" if hov else T["icon"], op=op)
        s.tc(x + 40, cy, 28, lab, 13, fill=col, op=op)
        if sc:
            s.tc(x + w - 14, cy, 28, sc, 12, fill="#DCE5F2" if hov else T["muted"], anchor="end", op=op)
        cy += 28
    return h

def toast(s, x, y, text, icon="info", color=None, w=None):
    T = s.T
    color = color or PAT["steel"]
    w = w or tw(text, 13) + 60
    s.rect(x, y, w, 40, fill="#232A37" if not T["dark"] else "#2B3342", rx=8)
    s.parts[-1] = s.parts[-1].replace("/>", ' filter="url(#sh)"/>')
    s.icon("ui", icon, x + 14, y + 12, 16, lighten(color, .3))
    s.tc(x + 40, y, 40, text, 13, fill="#F1F3F6")
    return w

def banner(s, x, y, w, text, color, icon="error", h=40, action=None):
    T = s.T
    s.rect(x, y, w, h, fill=color, fop=0.12 if not T["dark"] else 0.22, rx=8)
    s.rect(x, y, w, h, fill="none", stroke=color, rx=8, op=0.45)
    s.icon("ui", icon, x + 12, y + (h - 18) / 2, 18, color if not T["dark"] else lighten(color, .3))
    s.tc(x + 40, y, h, text, 13, fill=T["text"], maxw=w - 60 - (tw(action, 13, 600) + 30 if action else 0))
    if action:
        button(s, x + w - tw(action, 13, 600) - 36, y + (h - 28) / 2, action)

def panel_title(s, x, y, title, sub=None):
    T = s.T
    s.text(x, y + 22, title, 18, weight=600)
    if sub:
        s.text(x + tw(title, 18, 600) + 10, y + 22, sub, 13, fill=T["text2"])


def dim(s):
    T = s.T
    s.rect(0, 0, W, H, fill=T["overlay"], fop=T["overlay_a"])


# ---------- editing ----------

def details_integer(s, x0, y0, x1, y1):
    T = s.T
    p = (0, 1)
    n = node_by_path(p)
    s.rect(x0, y0, x1 - x0, y1 - y0, fill=T["bg"])
    y = details_header(s, x0, y0 + 4, x1, n, p)
    s.line(x0 + 16, y, x1 - 16, y, T["border"])
    y += 14
    s.text(x0 + 16, y + 12, "Value", 12.5, weight=600)
    s.text(x0 + 16 + 44, y + 12, "Decimal, or hex with 0x", 12, fill=T["muted"])
    y += 22
    field(s, x0 + 16, y, 300, "0x1000", mono=True, focus=True)
    y += 36
    s.text(x0 + 16, y + 10, "= 4096", 12.5, fill=T["text2"], family="JetBrains Mono")
    s.text(x0 + 16, y + 30, "Encodes as 02 02 10 00 (2 content bytes, was 1)", 12.5, fill=T["text2"], family="JetBrains Mono")
    y += 44
    s.icon("ui", "info", x0 + 16, y + 1, 16, PAT["steel"])
    s.text(x0 + 40, y + 13, "Lengths of tbsCertificate and Certificate are re-encoded on Apply.", 12.5, fill=T["text2"])
    y += 30
    button(s, x0 + 16, y, "Apply", primary=True)
    button(s, x0 + 16 + tw("Apply", 13, 600) + 34, y, "Revert")


@screen
def editing_light():
    def after(s):
        T = s.T
        # context menu next to the serialNumber row
        ry = CY0 + TB_H + 28 + ROW_H * 4
        menu(s, 480, ry + 14, [
            ("Expand subtree", "expand-all", None, True), ("Collapse subtree", "collapse-all", None, True), None,
            ("Copy as hex", "copy"), ("Copy as Base64", "copy"), ("*Copy element", "copy", "⌘C"), ("Cut", "cut", "⌘X"),
            ("Paste before", "paste"), ("Paste after", "paste", "⌘V"), ("Paste as last child", "paste", None, True), None,
            ("Add element…", "add-child"), ("Delete", "delete", "⌫"), None,
            ("Parse as ASN.1", "parse-nested", None, True), ("Save element as…", "save-as"), ("View hashes", "hash")], w=240)
        toast(s, W - 330, CY1 - 56, "Applied to notBefore. ⌘Z undoes it.", icon="check", color=PAT["verdigris"])
    s = workbench(LIGHT, selected=(0, 1), tabs=(("X509.cer", True), ("PKCS8_EC_PRIVATE.pem", False)),
                  details=details_integer, dirty=True, overrides={(0, 4, 0): "2026-01-01 00:00:00 UTC"}, after=after)
    return finish(s)


# ---------- input text ----------

PEM = open(A + "/samples/X509.cer").read().strip().splitlines()

def input_editor(s, x0, y0, x1, y1, lines, err_line=None, err=None, ok=None):
    T = s.T
    s.rect(x0, y0, x1 - x0, y1 - y0, fill=T["code_bg"])
    gy = y0 + 14
    lh = 20
    s.rect(x0, y0, 44, y1 - y0, fill=T["panel2"] if not T["dark"] else T["side"])
    s.line(x0 + 44.5, y0, x0 + 44.5, y1 - 60, T["border"])
    for i, ln in enumerate(lines):
        if gy + lh > y1 - 70:
            break
        if err_line == i:
            s.rect(x0 + 45, gy, x1 - x0 - 45, lh, fill=PAT["crimson"], fop=0.10)
        s.tc(x0 + 34, gy, lh, str(i + 1), 11.5, fill=T["muted"], anchor="end", family="JetBrains Mono")
        s.tc(x0 + 56, gy, lh, ln, 12, family="JetBrains Mono", fill=T["text"])
        gy += lh
    if err_line is not None:
        pass
    # result strip under the editor
    by = y1 - 56
    s.line(x0, by, x1, by, T["border"])
    if err:
        s.icon("ui", "error", x0 + 14, by + 10, 16, PAT["crimson"])
        s.text(x0 + 38, by + 23, err, 13, fill=PAT["crimson"] if not T["dark"] else lighten(PAT["crimson"], .3))
        s.text(x0 + 38, by + 42, "Showing the last good parse.", 12.5, fill=T["text2"])
    if ok:
        s.icon("ui", "check", x0 + 14, by + 18, 16, PAT["verdigris"])
        s.text(x0 + 38, by + 31, ok, 13, fill=T["text2"])

@screen
def input_light():
    T = LIGHT
    s = window(T, tabs=[("X509.cer", False), ("Pasted text", True)], active_tab=1,
               status_left="", status_right="PEM · 405 bytes · 31 elements")
    doc_toolbar(s, view=1, dirty=True, can_undo=False)
    lines = list(PEM)
    bad = 4
    lines[bad] = lines[bad][:22] + "%" + lines[bad][23:]
    input_editor(s, SIDE_W, CY0 + TB_H, TREE_X1, CY1, lines, err_line=bad,
                 err="Line 5: '%' is not a Base64 character.")
    # caret on the error line
    cx = SIDE_W + 56 + tw(lines[bad][:23], 12, family="JetBrains Mono") + 1
    s.line(cx, CY0 + TB_H + 14 + 20 * bad + 3, cx, CY0 + TB_H + 14 + 20 * bad + 17, T["text"], 1.3)
    s.line(TREE_X1 + 0.5, CY0 + TB_H, TREE_X1 + 0.5, CY1, T["border"])
    hex_view(s, TREE_X1 + 1, CY0 + TB_H, W, 470, CERT, None)
    s.line(TREE_X1, 470.5, W, 470.5, T["border"])
    cx0 = TREE_X1 + (W - TREE_X1) / 2
    s.icon("ui", "eye", cx0 - 12, 560, 24, T["muted"])
    s.text(cx0, 610, "Select an element in Structure to edit its value.", 13, fill=T["text2"], anchor="middle")
    s.text(cx0, 632, "The structure re-parses 300 ms after you stop typing.", 12.5, fill=T["muted"], anchor="middle")
    return finish(s)


# ---------- tools ----------

TOOLS = [("Text dump", "text-dump"), ("Converter", "convert"), ("Hashes", "hash"), ("OID dictionary", "oid-dictionary"),
         ("Modules", "schema-modules"), ("Compare", "compare")]
TL_W = 190

def tools_frame(T, active, tabs=(("X509.cer", False), ("PKCS8_EC_PRIVATE.pem", False)), status_right="PEM · 405 bytes"):
    s = window(T, nav="Tools", tabs=list(tabs), status_right=status_right)
    x0 = SIDE_W
    s.rect(x0, CY0, TL_W, CY1 - CY0, fill=T["panel2"])
    s.line(x0 + TL_W - 0.5, CY0, x0 + TL_W - 0.5, CY1, T["border"])
    s.text(x0 + 16, CY0 + 30, "Tools", 12.5, weight=600, fill=T["text2"])
    y = CY0 + 44
    for lab, ic in TOOLS:
        act = lab == active
        if act:
            s.rect(x0 + 8, y, TL_W - 16, 32, fill=T["navsel"], rx=6)
        s.icon("ui", ic, x0 + 18, y + 8, 16, PAT["steel"] if act else T["icon"])
        s.tc(x0 + 44, y, 32, lab, 13, weight=600 if act else 400, fill=T["text"] if act else T["text2"])
        y += 36
    return s, x0 + TL_W, CY0, W, CY1

def tool_header(s, x0, y0, x1, title, sub=None, right=None):
    T = s.T
    s.rect(x0, y0, x1 - x0, 56, fill=T["bg"])
    s.line(x0, y0 + 55.5, x1, y0 + 55.5, T["border"])
    panel_title(s, x0 + 20, y0 + 6, title, sub)
    if right:
        rx = x1 - 16
        for item in right[::-1]:
            kind = item[0]
            if kind == "btn":
                w = tw(item[1], 13, 600 if item[3] else 400) + 24 + (22 if item[2] else 0)
                rx -= w
                button(s, rx, y0 + 14, item[1], icon=item[2], primary=item[3])
                rx -= 8
            elif kind == "seg":
                w = sum(tw(t, 13, 600) + 24 for t in item[1]) + 4
                rx -= w
                segmented(s, rx, y0 + 14, item[1], item[2])
                rx -= 12


def dump_lines():
    out = []
    names = {16: "SEQUENCE", 17: "SET", 2: "INTEGER", 6: "OBJECT", 5: "NULL", 3: "BIT STRING", 19: "PRINTABLESTRING",
             23: "UTCTIME", 24: "GENERALIZEDTIME"}
    for n in der.flat(ROOTS):
        nm = f"cont [ {n.num} ]" if n.cls == 2 else names.get(n.num, "?")
        line = f"{n.start:>5}:d={n.depth:<2} hl={n.cs - n.start} l={n.ce - n.cs:>4} {'cons' if n.cons else 'prim'}: {nm:<18}"
        c = CERT[n.cs:n.ce]
        if not n.cons and n.cls == 0:
            if n.num == 2:
                line += ":" + c.hex().upper()
            elif n.num == 6:
                d = der.oid_str(c); line += ":" + der.OIDS.get(d, d)
            elif n.num in (19, 23, 24):
                line += ":" + c.decode()
        out.append(line)
    return out

@screen
def tool_dump_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "Text dump")
    tool_header(s, x0, y0, x1, "Text dump", "of X509.cer",
                right=[("seg", ["OpenSSL", "certutil"], 0), ("btn", "Copy", "copy", False), ("btn", "Save as…", "save-as", False)])
    s.rect(x0, y0 + 56, x1 - x0, y1 - y0 - 56, fill=T["code_bg"])
    y = y0 + 72
    for ln in dump_lines():
        if y > y1 - 18:
            break
        s.text(x0 + 20, y + 13, ln, 12, family="JetBrains Mono", space=True, maxw=x1 - x0 - 40)
        y += 19.5
    return finish(s)

@screen
def tool_converter_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "Converter")
    tool_header(s, x0, y0, x1, "Converter", None, right=[("btn", "Open in workbench", "external-link", True)])
    bx0, bx1 = x0 + 20, x1 - 20
    y = y0 + 72
    s.tc(bx0, y, 28, "Input", 13, weight=600)
    dropdown(s, bx0 + 56, y, 150, "Hex (spaced)")
    s.icon("ui", "check", bx0 + 222, y + 6, 16, PAT["verdigris"])
    s.tc(bx0 + 244, y, 28, "405 bytes decoded", 12.5, fill=T["text2"])
    y += 38
    ih = 250
    s.rect(bx0, y, bx1 - bx0, ih, fill=T["code_bg"], stroke=T["field_border"], rx=6)
    hexs = CERT.hex().upper()
    rows = [" ".join(hexs[i:i + 2] for i in range(j, min(j + 48, len(hexs)), 2)) for j in range(0, len(hexs), 48)]
    yy = y + 10
    for r in rows:
        if yy > y + ih - 24:
            break
        s.text(bx0 + 12, yy + 13, r, 12, family="JetBrains Mono")
        yy += 19
    y += ih + 12
    cx = (bx0 + bx1) / 2
    s.circle(cx, y + 14, 16, T["btn"], stroke=T["btn_border"])
    s.add(f'<g transform="rotate(90 {cx} {y + 14})">')
    s.icon("ui", "convert", cx - 9, y + 5, 18, T["icon"])
    s.add("</g>")
    y += 40
    s.tc(bx0, y, 28, "Output", 13, weight=600)
    dropdown(s, bx0 + 64, y, 110, "PEM")
    s.tc(bx0 + 190, y, 28, "Label", 12.5, fill=T["text2"])
    field(s, bx0 + 232, y, 170, "CERTIFICATE", mono=True)
    button(s, bx1 - 84, y, "Copy", icon="copy")
    y += 38
    oh = y1 - 20 - y
    s.rect(bx0, y, bx1 - bx0, oh, fill=T["code_bg"], stroke=T["field_border"], rx=6)
    pem = ["-----BEGIN CERTIFICATE-----"] + textwrap.wrap(base64.b64encode(CERT).decode(), 64) + ["-----END CERTIFICATE-----"]
    yy = y + 10
    for r in pem:
        if yy > y + oh - 22:
            break
        s.text(bx0 + 12, yy + 13, r, 12, family="JetBrains Mono")
        yy += 19
    return finish(s)


def hashes_rows():
    n = node_by_path((0,))
    whole = CERT[n.start:n.ce]; val = CERT[n.cs:n.ce]
    rows = []
    for nm, f in [("MD5", hashlib.md5), ("SHA-1", hashlib.sha1), ("SHA-256", hashlib.sha256), ("SHA-384", hashlib.sha384), ("SHA-512", hashlib.sha512)]:
        rows.append((nm, f(whole).hexdigest(), f(val).hexdigest()))
    return rows

@screen
def tool_hashes_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "Hashes")
    tool_header(s, x0, y0, x1, "Hashes", "of the selected element")
    y = y0 + 76
    s.icon("node", "sequence", x0 + 20, y, 20)
    s.text(x0 + 48, y + 15, "SEQUENCE", 15, weight=600)
    s.text(x0 + 48 + tw("SEQUENCE", 15, 600) + 10, y + 15, "tbsCertificate  in X509.cer", 13, fill=T["text2"], family="JetBrains Mono", space=True)
    y += 30
    nn = node_by_path((0,))
    s.text(x0 + 48, y + 12, f"Whole element: {nn.ce - nn.start} bytes. Value only: {nn.ce - nn.cs} bytes.", 12.5, fill=T["muted"])
    y += 34
    cw = (x1 - x0 - 40 - 90) / 2
    s.rect(x0 + 20, y, x1 - x0 - 40, 30, fill=T["panel2"], rx=6)
    s.tc(x0 + 32, y, 30, "Algorithm", 12, weight=600, fill=T["text2"])
    s.tc(x0 + 110, y, 30, "Whole element", 12, weight=600, fill=T["text2"])
    s.tc(x0 + 110 + cw, y, 30, "Value only", 12, weight=600, fill=T["text2"])
    y += 34
    for nm, a, b in hashes_rows():
        s.tc(x0 + 32, y, 38, nm, 13, weight=600)
        for i, hv in enumerate([a, b]):
            cx = x0 + 110 + cw * i
            s.tc(cx, y, 38, hv, 12, family="JetBrains Mono", maxw=cw - 46)
            iconbtn(s, cx + cw - 40, y + 5, "copy")
        y += 38
        s.line(x0 + 20, y - 0.5, x1 - 20, y - 0.5, T["border"])
    y += 20
    s.text(x0 + 20, y + 12, "Hex digests are lowercase. Copy puts the full digest on the clipboard.", 12.5, fill=T["muted"])
    return finish(s)


OIDROWS = [("2.5.4.3", "commonName", "built-in"), ("2.5.4.6", "countryName", "built-in"), ("2.5.4.7", "localityName", "built-in"),
           ("2.5.4.8", "stateOrProvinceName", "built-in"), ("2.5.4.10", "organizationName", "built-in"),
           ("2.5.4.11", "organizationalUnitName", "built-in"), ("2.5.4.11.1", "collectiveOrganizationalUnitName", "built-in"),
           ("1.3.6.1.4.1.55555.1.1", "acmeDeviceName", "yours"), ("1.3.6.1.4.1.55555.1.2", "acmeModelName", "yours")]

@screen
def tool_oids_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "OID dictionary")
    tool_header(s, x0, y0, x1, "OID dictionary", "2,769 built-in, 2 yours", right=[("btn", "Add OID", "plus", True)])
    y = y0 + 72
    field(s, x0 + 20, y, 320, "name", icon="search", focus=True)
    s.text(x0 + 352, y + 19, "9 of 75 matches", 12.5, fill=T["text2"])
    y += 44
    c1, c2, c3 = x0 + 32, x0 + 250, x1 - 150
    s.rect(x0 + 20, y, x1 - x0 - 40, 30, fill=T["panel2"], rx=6)
    for cx, lab in [(c1, "OID"), (c2, "Name"), (c3, "Source")]:
        s.tc(cx, y, 30, lab, 12, weight=600, fill=T["text2"])
    y += 32
    # inline add row
    s.rect(x0 + 20, y, x1 - x0 - 40, 40, fill=PAT["steel"], fop=0.07, rx=6)
    field(s, c1 - 6, y + 6, 200, "1.3.6.1.4.1.55555.1.3", mono=True)
    field(s, c2 - 6, y + 6, 250, "acmeBatchId", focus=True)
    button(s, c3 - 6, y + 6, "Save", primary=True)
    button(s, c3 + 56, y + 6, "Cancel")
    y += 44
    for oid, nm, src in OIDROWS:
        s.tc(c1, y, 34, oid, 12.5, family="JetBrains Mono")
        s.tc(c2, y, 34, nm, 13)
        badge(s, c3, y + 7, src, PAT["slate"] if src == "built-in" else PAT["verdigris"])
        if src == "yours":
            iconbtn(s, x1 - 90, y + 3, "edit")
            iconbtn(s, x1 - 58, y + 3, "delete")
        y += 34
        s.line(x0 + 20, y - 0.5, x1 - 20, y - 0.5, T["border"])
    y += 14
    s.text(x0 + 20, y + 12, "Your entries override built-in names and are saved as you type.", 12.5, fill=T["muted"])
    return finish(s)


MODULES = ["KerberosV5", "Known_ASN1_Types", "NIST-SHA2", "PKCS-1 (RFC 8017)", "PKCS-5 (RFC 8018)", "PKCS-8 (RFC 5958)",
           "PKCS-9 (RFC 2985)", "PKCS-10 (RFC 2986)", "PKCS-12 (RFC 7292)", "PKIX1Explicit88", "PKIX1Implicit88",
           "PKIXAttributeCertificate", "AttributeCertificateVersion1", "CryptographicMessageSyntax2004", "ECPrivateKey", "UsefulDefinitions"]
TYPES = ["AlgorithmIdentifier", "Attribute", "AttributeTypeAndValue", "Certificate", "CertificateList", "Extension",
         "Extensions", "Name", "RelativeDistinguishedName", "SubjectPublicKeyInfo", "TBSCertificate", "TBSCertList", "Time",
         "Validity", "Version"]
FIELDS = [("version", "[0] Version", "DEFAULT v1"), ("serialNumber", "CertificateSerialNumber", ""),
          ("signature", "AlgorithmIdentifier", ""), ("issuer", "Name", ""), ("validity", "Validity", ""),
          ("subject", "Name", ""), ("subjectPublicKeyInfo", "SubjectPublicKeyInfo", ""),
          ("issuerUniqueID", "[1] IMPLICIT UniqueIdentifier", "OPTIONAL"),
          ("subjectUniqueID", "[2] IMPLICIT UniqueIdentifier", "OPTIONAL"), ("extensions", "[3] Extensions", "OPTIONAL")]

@screen
def tool_modules_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "Modules")
    tool_header(s, x0, y0, x1, "Modules", "16 bundled", right=[("btn", "Apply to selection", "check", True)])
    cols = [(x0, x0 + 230, "Module"), (x0 + 230, x0 + 450, "Type"), (x0 + 450, x1, "TBSCertificate ::= SEQUENCE")]
    for i, (a, b, t) in enumerate(cols):
        if i:
            s.line(a + 0.5, y0 + 56, a + 0.5, y1, T["border"])
        s.text(a + 16, y0 + 80, t, 12, weight=600, fill=T["text2"], family="JetBrains Mono" if i == 2 else "Inter")
    y = y0 + 92
    for m in MODULES:
        if y > y1 - 30: break
        act = m == "PKIX1Explicit88"
        if act:
            s.rect(x0 + 6, y, 218, 28, fill=T["sel"], rx=5)
        s.tc(x0 + 16, y, 28, m, 12.5, fill="#FFFFFF" if act else T["text"], maxw=200)
        y += 30
    y = y0 + 92
    for t in TYPES:
        act = t == "TBSCertificate"
        if act:
            s.rect(x0 + 236, y, 208, 28, fill=T["sel"], rx=5)
        s.tc(x0 + 246, y, 28, t, 12.5, fill="#FFFFFF" if act else T["text"], maxw=190)
        y += 30
    y = y0 + 96
    fx = x0 + 466
    for name, typ, mod in FIELDS:
        s.icon("ui", "chevron-right", fx, y + 7, 14, T["muted"])
        s.tc(fx + 20, y, 28, name, 13, weight=600)
        s.tc(fx + 170, y, 28, typ, 12, family="JetBrains Mono", fill=T["text2"], maxw=x1 - fx - 280)
        if mod:
            badge(s, x1 - 20 - tw(mod, 11.5, 600) - 14, y + 4, mod, PAT["bluing"] if mod == "OPTIONAL" else PAT["brass"])
        y += 32
        s.line(fx, y - 2, x1 - 20, y - 2, T["border"])
    y += 20
    s.icon("ui", "info", fx, y, 16, PAT["steel"])
    s.text(fx + 24, y + 12, "Apply to selection labels the selected element as TBSCertificate.", 12.5, fill=T["text2"])
    return finish(s)


# compare: build a synthetic diff on the certificate rows
@screen
def tool_compare_light():
    T = LIGHT
    s, x0, y0, x1, y1 = tools_frame(T, "Compare", tabs=(("X509.cer", False), ("X509-renewed.cer", False)))
    tool_header(s, x0, y0, x1, "Compare", None)
    y = y0 + 70
    mid = (x0 + x1) / 2
    dropdown(s, x0 + 20, y, mid - x0 - 36, "X509.cer", icon=None)
    dropdown(s, mid + 16, y, x1 - mid - 36, "X509-renewed.cer")
    s.icon("ui", "compare", mid - 9, y + 5, 18, T["icon"])
    y += 40
    # summary + legend
    s.text(x0 + 20, y + 16, "4 differences", 15, weight=600)
    lx = x0 + 150
    for lab, c in [("Changed", PAT["brass"]), ("Only left", PAT["crimson"]), ("Only right", PAT["verdigris"])]:
        s.rect(lx, y + 6, 12, 12, fill=c, fop=0.3, rx=3)
        s.rect(lx, y + 6, 12, 12, fill="none", stroke=c, rx=3)
        lx += 18 + s.text(lx + 18, y + 16, lab, 12.5, fill=T["text2"]) + 16
    iconbtn(s, x1 - 84, y, "chevron-down")
    iconbtn(s, x1 - 52, y, "chevron-right")
    y += 34
    s.line(x0, y, x1, y, T["border"])
    s.line(mid, y, mid, y1, T["border"])
    rows = [
        # depth, name, label, left, right, kind
        (0, "SEQUENCE", "", "", "", "C", "seq"),
        (1, "SEQUENCE", "tbsCertificate", "", "", "C", "seq"),
        (2, "[0]", "version", "", "", "S", "ctx"),
        (2, "INTEGER", "serialNumber", "1", "4096", "C", "int"),
        (2, "SEQUENCE", "signature", "", "", "S", "seq"),
        (2, "SEQUENCE", "issuer", "", "", "S", "seq"),
        (2, "SEQUENCE", "validity", "", "", "C", "seq"),
        (3, "UTCTime", "notBefore", "2007-01-12 23:12:34 UTC", "2026-01-01 00:00:00 UTC", "C", "time"),
        (3, "GeneralizedTime", "notAfter", "2106-12-19 23:12:34 UTC", "2106-12-19 23:12:34 UTC", "S", "time"),
        (2, "SEQUENCE", "subject", "", "", "S", "seq"),
        (2, "SEQUENCE", "subjectPublicKeyInfo", "", "", "S", "seq"),
        (2, "[3]", "extensions", None, "", "R", "ctx"),
        (3, "SEQUENCE", "Extensions", None, "", "R", "seq"),
        (4, "SEQUENCE", "Extension", None, "", "R", "seq"),
        (5, "OBJECT IDENTIFIER", "extnID", None, "2.5.29.19 basicConstraints", "R", "oid"),
        (5, "OCTET STRING", "extnValue", None, "(5 bytes) encapsulated", "R", "enc"),
        (1, "SEQUENCE", "signatureAlgorithm", "", "", "S", "seq"),
        (1, "BIT STRING", "signatureValue", "(0 unused bits) F6EE06AC01…", "(0 unused bits) 3A91C0D2E4…", "C", "bits"),
    ]
    y += 6
    col = {"C": PAT["brass"], "L": PAT["crimson"], "R": PAT["verdigris"]}
    for d, nm, lab, lv, rv, k, fam in rows:
        if y + 24 > y1:
            break
        for side, (sx0, sx1), val in [(0, (x0, mid), lv), (1, (mid, x1), rv)]:
            present = val is not None
            if k in col and present:
                s.rect(sx0 + 4, y, sx1 - sx0 - 8, 24, fill=col[k], fop=0.16, rx=4)
            if not present:
                s.rect(sx0 + 4, y, sx1 - sx0 - 8, 24, fill="none", stroke=T["border2"], rx=4, dash="3 3")
                continue
            x = sx0 + 12 + 14 * d
            s.icon("node", FAMILY_ICON[fam], x, y + 4, 16)
            x += 22
            x += s.tc(x, y, 24, nm, 12.5, weight=600 if fam in ("seq", "ctx") else 400) + 6
            if lab:
                x += s.tc(x, y, 24, lab, 12.5, fill=T["text2"]) + 8
            if val:
                s.tc(x, y, 24, val, 12, fill=T["text"], maxw=sx1 - x - 12)
        y += 26
    return finish(s)


# ---------- palette, settings, about ----------

@screen
def palette_light():
    def after(s):
        T = s.T
        dim(s)
        px, pw = (W - 560) / 2 + 100, 560
        py = 120
        items = [("Command palette", "command", "⌘K"), ("Collapse all", "collapse-all", ""), ("Converter", "convert", ""),
                 ("Compare", "compare", ""), ("Close tab", "close", "⌘W"), ("OID dictionary", "oid-dictionary", "")]
        ph = 56 + len(items) * 38 + 44
        s.rect(px, py, pw, ph, fill=T["bg"], stroke=T["border2"], rx=12)
        s.parts[-1] = s.parts[-1].replace("/>", ' filter="url(#sh)"/>')
        s.icon("ui", "search", px + 18, py + 18, 20, T["muted"])
        s.text(px + 48, py + 34, "co", 17)
        s.line(px + 48 + tw("co", 17) + 2, py + 18, px + 48 + tw("co", 17) + 2, py + 40, T["text"], 1.4)
        s.line(px, py + 56.5, px + pw, py + 56.5, T["border"])
        y = py + 62
        for i, (lab, ic, sc) in enumerate(items):
            if i == 0:
                s.rect(px + 6, y, pw - 12, 36, fill=T["sel"], rx=7)
            fg = "#FFFFFF" if i == 0 else T["text"]
            s.icon("ui", ic, px + 20, y + 9, 18, "#FFFFFF" if i == 0 else T["icon"])
            s.tc(px + 52, y, 36, lab, 14, fill=fg, weight=600 if i == 0 else 400)
            if sc:
                kw = tw(sc, 12, 600) + 14
                s.rect(px + pw - 20 - kw, y + 8, kw, 20, fill="#FFFFFF" if i == 0 else T["btn"], fop=0.2 if i == 0 else None, rx=4)
                s.tc(px + pw - 20 - kw / 2, y + 8, 20, sc, 12, weight=600, fill=fg, anchor="middle")
            y += 38
        s.line(px, y + 4.5, px + pw, y + 4.5, T["border"])
        s.tc(px + 18, y + 6, 36, "Enter runs the highlighted command. Esc closes.", 12, fill=T["muted"])
    s = workbench(LIGHT, after=after)
    return finish(s)


@screen
def settings_light():
    T = LIGHT
    s = window(T, nav="Settings", tabs=[("X509.cer", False), ("PKCS8_EC_PRIVATE.pem", False)], status_right="PEM · 405 bytes")
    x0 = SIDE_W + 48
    y = CY0 + 32
    s.text(x0, y + 22, "Settings", 24, weight=600)
    y += 56
    s.text(x0, y + 14, "Appearance", 14, weight=600)
    y += 28
    s.rect(x0, y, 620, 64, fill=T["panel2"], stroke=T["border"], rx=10)
    s.tc(x0 + 18, y, 64, "Theme", 13.5)
    segmented(s, x0 + 620 - 18 - (sum(tw(t, 13, 600) + 24 + 20 for t in ["System", "Light", "Dark"]) + 4), y + 18,
              ["System", "Light", "Dark"], 0, icons=["sidebar", "theme-light", "theme-dark"])
    y += 88
    s.text(x0, y + 14, "Tree view", 14, weight=600)
    s.text(x0 + 80, y + 14, "Changes apply at once and are saved.", 12.5, fill=T["muted"])
    y += 28
    toggles = [("Show offset", "@0x1A2 column", True), ("Show length", "len 30 column", True),
               ("Show tag number", "tag 0x30 column", False), ("Show element path", "tbsCertificate.validity…", False),
               ("Integers as hex", "0x2A instead of 42", False), ("ISO 8601 dates", "2026-01-01T00:00:00Z", True),
               ("Raw hex values", "show content bytes instead of decoded values", False)]
    s.rect(x0, y, 620, 48 * len(toggles), fill=T["panel2"], stroke=T["border"], rx=10)
    for i, (lab, hint, on) in enumerate(toggles):
        if i:
            s.line(x0 + 16, y + 0.5, x0 + 604, y + 0.5, T["border"])
        s.tc(x0 + 18, y, 48, lab, 13.5)
        s.tc(x0 + 190, y, 48, hint, 12.5, fill=T["muted"], family="JetBrains Mono" if "0x" in hint or "T00" in hint or "@" in hint or "len" in hint or "tbs" in hint else "Inter")
        toggle(s, x0 + 620 - 52, y + 14, on)
        y += 48
    y += 24
    s.text(x0, y + 14, "Data", 14, weight=600)
    y += 28
    s.rect(x0, y, 620, 64, fill=T["panel2"], stroke=T["border"], rx=10)
    s.text(x0 + 18, y + 26, "Settings, session and your OIDs are stored in", 13)
    s.text(x0 + 18, y + 46, "~/Library/Application Support/dev.rusty-asn1.Rusty-ASN.1", 12, fill=T["text2"], family="JetBrains Mono")
    button(s, x0 + 620 - 18 - 130, y + 18, "Show in Finder", w=130)
    # About link
    s.text(x0 + 680, CY0 + 120, "", 12)
    return finish(s)


@screen
def about_light():
    T = LIGHT
    s = window(T, nav="Settings", tabs=[("X509.cer", False)], status_right="PEM · 405 bytes")
    cx = (SIDE_W + W) / 2
    y = CY0 + 50
    s.add(f'<image x="{cx - 48}" y="{y}" width="96" height="96" href="{A}/brand/generated/app-icon-256.png"/>')
    y += 124
    s.text(cx, y, "Rusty ASN.1", 26, weight=600, anchor="middle")
    s.text(cx, y + 26, "Version 0.1.0", 13, fill=T["text2"], anchor="middle")
    s.text(cx, y + 54, "View, edit and convert ASN.1, BER and DER data.", 14, anchor="middle")
    y += 88
    tx0, tx1 = cx - 330, cx + 330
    s.text(tx0, y + 14, "Licences", 14, weight=600)
    y += 26
    rows = [("ASN1Viewer", "Apache-2.0", "ASN.1 modules, sample files, OID list"),
            ("dumpasn1.cfg (Peter Gutmann)", "see upstream", "origin of the OID list"),
            ("XCA", "BSD", "misc/oids.text, merged into the OID list"),
            ("Inter", "OFL-1.1", "UI typeface"), ("JetBrains Mono", "OFL-1.1", "hex view and dumps")]
    s.rect(tx0, y, tx1 - tx0, 40 * len(rows), fill=T["panel2"], stroke=T["border"], rx=10)
    for i, (a, b, c) in enumerate(rows):
        if i:
            s.line(tx0 + 14, y + 0.5, tx1 - 14, y + 0.5, T["border"])
        s.tc(tx0 + 18, y, 40, a, 13, weight=600)
        badge(s, tx0 + 250, y + 10, b, PAT["slate"])
        s.tc(tx0 + 370, y, 40, c, 12.5, fill=T["text2"], maxw=280)
        y += 40
    y += 18
    s.text(tx0, y + 12, "Asn1Editor.WPF (MIT) is credited as feature inspiration; no code or data was taken from it.", 12.5, fill=T["muted"])
    return finish(s)


# ---------- resilience ----------

BROKEN = bytearray(CERT)
BROKEN[0x3F + 1] = 0x3F   # notAfter declares 63 bytes, only 15 are there

@screen
def malformed_light():
    T = LIGHT
    s = window(T, tabs=[("X509-damaged.cer", False)],
               status_left="", status_right="offset 0x3F · header 2 · content 15 · depth 3 · DER · 405 bytes")
    doc_toolbar(s, schema=None)
    s.add("")
    # banner on top of the tree
    by = CY0 + TB_H + 8
    banner(s, SIDE_W + 10, by, TREE_X1 - SIDE_W - 20, "1 element could not be decoded. Everything else is shown as parsed.",
           PAT["brass"], icon="warning")
    mal = {(0, 4, 1): "declared length 63 exceeds the 15 bytes available"}
    tree(s, DEFAULT_EXP, (0, 4, 1), y0=by + 48, labels=False, malformed=mal)
    s.line(TREE_X1 + 0.5, CY0 + TB_H, TREE_X1 + 0.5, CY1, T["border"])
    n = node_by_path((0, 4, 1))
    hex_view(s, TREE_X1 + 1, CY0 + TB_H, W, 470, bytes(BROKEN), n, 0)
    s.line(TREE_X1, 470.5, W, 470.5, T["border"])
    x0 = TREE_X1 + 1
    y = 476
    s.icon("node", "malformed", x0 + 16, y + 16, 20)
    s.text(x0 + 44, y + 31, "Malformed element", 16, weight=600)
    y += 46
    cx = x0 + 16
    for k, v in [("Tag", "0x18"), ("Declared", "63"), ("Available", "15"), ("Offset", "0x003F")]:
        cx += s.text(cx, y + 14, k, 12, fill=T["muted"]) + 6
        cx += s.text(cx, y + 14, v, 12, family="JetBrains Mono") + 18
    y += 34
    banner(s, x0 + 16, y, W - x0 - 32, "GeneralizedTime declares 63 bytes, but its parent has 15 left.", PAT["crimson"], icon="error")
    y += 54
    s.text(x0 + 16, y + 12, "Edit it as raw bytes, or fix the length and re-parse.", 12.5, fill=T["text2"])
    y += 26
    field(s, x0 + 16, y, W - x0 - 32, "32 31 30 36 31 32 31 39 32 33 31 32 33 34 5A", mono=True)
    y += 40
    button(s, x0 + 16, y, "Apply", primary=True, disabled=True)
    button(s, x0 + 16 + tw("Apply", 13, 600) + 34, y, "Revert", disabled=True)
    return finish(s)


@screen
def garbage_light():
    T = LIGHT
    s = window(T, tabs=[("X509.cer", False), ("photo.png", False)], active_tab=1, status_right="Binary · 18,204 bytes")
    doc_toolbar(s, view=1, schema=None)
    y = CY0 + TB_H + 12
    banner(s, SIDE_W + 12, y, W - SIDE_W - 24,
           "This doesn't look like ASN.1: unreadable element header at offset 0x0. Check the input format, or paste the data as hex.",
           PAT["crimson"], icon="error", h=44)
    y += 58
    png = bytes.fromhex("89504E470D0A1A0A0000000D49484452000002800000019008060000006DA1E3B30000000173524742") + bytes(range(0, 256, 7))
    lines = []
    for i in range(0, 16 * 22, 16):
        chunk = (png * 8)[i:i + 16]
        lines.append(" ".join(f"{b:02X}" for b in chunk))
    input_editor(s, SIDE_W + 12, y, W - 12, CY1 - 12, lines)
    s.rect(SIDE_W + 12, y, W - SIDE_W - 24, CY1 - 12 - y, fill="none", stroke=T["border"], rx=6)
    s.text(SIDE_W + 36, CY1 - 33, "Nothing was parsed. Edit the text above, or open a different file.", 13, fill=T["text2"])
    toast(s, W - 470, CY1 - 120, "This file is 18.4 MB. Rusty ASN.1 opens files up to 16 MiB.", icon="warning", color=PAT["brass"])
    return finish(s)
