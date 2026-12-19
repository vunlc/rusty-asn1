import os
from screens import screen
from mock import *
from workbench import *
from screens2 import dropdown, banner, menu, toast, badge, panel_title

STATUS_COL = {"valid": PAT["verdigris"], "expired": PAT["brass"], "untrusted": PAT["brass"], "trusted": PAT["verdigris"],
              "invalid": PAT["crimson"], "revoked": PAT["crimson"], "pending": PAT["pewter"], "unsupported": PAT["pewter"]}

def status_badge(s, x, y, kind, label=None):
    s.icon("status", kind, x, y + 2, 16)
    return 20 + s.tc(x + 20, y, 20, label or kind.capitalize(), 12.5, fill=STATUS_COL.get(kind, s.T["text2"]), weight=600)

CERTS = [  # depth, icon, name, expires, status
    (0, "cert-root-ca", "Example Root CA", "2033-01-12", "trusted", "Trusted"),
    (1, "cert-intermediate-ca", "Example Issuing CA 2", "2029-04-04", "valid", "Valid"),
    (2, "cert-end-entity", "api.example.com", "2026-11-15", "expired", "Expired"),
    (2, "cert-end-entity", "intranet.example.com", "2027-06-01", "valid", "Valid"),
    (2, "cert-end-entity", "mail.example.com", "2027-02-20", "revoked", "Revoked"),
    (0, "cert-self-signed", "dev-laptop.local", "2027-09-30", "untrusted", "Untrusted"),
]

def cert_list(s, x0, y0, x1, y1, sel="api.example.com", title="Certificates", sub="from 3 open files", new=False):
    T = s.T
    s.rect(x0, y0, x1 - x0, y1 - y0, fill=T["bg"])
    s.text(x0 + 20, y0 + 32, title, 18, weight=600)
    if new:
        button(s, x1 - 20 - (tw("New", 13, 600) + 46), y0 + 12, "New", icon="plus", primary=True)
    s.text(x0 + 20, y0 + 52, sub, 12.5, fill=T["text2"])
    y = y0 + 66
    field(s, x0 + 20, y, x1 - x0 - 80, "", "Filter by name, issuer or serial", icon="filter")
    iconbtn(s, x1 - 52, y, "sort")
    y += 40
    s.rect(x0, y, x1 - x0, 24, fill=T["panel2"])
    s.line(x0, y + 23.5, x1, y + 23.5, T["border"])
    s.tc(x0 + 20, y, 24, "Name", 11.5, weight=600, fill=T["muted"])
    s.tc(x1 - 150, y, 24, "Expires", 11.5, weight=600, fill=T["muted"])
    y += 28
    for d, ic, nm, exp, st, stl in CERTS:
        act = nm == sel
        if act:
            s.rect(x0 + 4, y, x1 - x0 - 8, 32, fill=T["navsel"], rx=6)
        x = x0 + 14 + d * 18
        if d < 2 and nm != "dev-laptop.local":
            s.icon("ui", "chevron-down", x - 2, y + 9, 14, T["muted"])
        x += 14
        s.icon("entity", ic, x, y + 6, 20, T["icon"])
        s.tc(x + 28, y, 32, nm, 13, weight=600 if act else 400, maxw=x1 - 170 - x - 28 - 20)
        s.icon("status", st, x1 - 170, y + 8, 16)
        s.tc(x1 - 150, y, 32, exp, 12.5, fill=T["text2"], family="JetBrains Mono")
        y += 34

def kv(s, x, y, k, v, kw=110, mono=False, vcol=None, maxw=None):
    T = s.T
    s.text(x, y, k, 12.5, fill=T["text2"])
    s.text(x + kw, y, v, 12.5 if mono else 13, family="JetBrains Mono" if mono else "Inter", fill=vcol or T["text"], maxw=maxw)

@screen
def m2_certificate_light():
    T = LIGHT
    s = window(T, nav="Certificates", nav_items=M2_NAV, tabs=[("X509.cer", False), ("chain.p7b", False)], active_tab=1,
               status_right="6 certificates in 3 open files")
    LX1 = SIDE_W + 400
    cert_list(s, SIDE_W, CY0, LX1, CY1)
    s.line(LX1 + 0.5, CY0, LX1 + 0.5, CY1, T["border"])
    x0 = LX1 + 1
    s.rect(x0, CY0, W - x0, CY1 - CY0, fill=T["panel2"])
    y = CY0 + 20
    s.icon("entity", "cert-end-entity", x0 + 24, y, 44, T["icon"])
    s.text(x0 + 80, y + 20, "api.example.com", 20, weight=600)
    bx = x0 + 80
    bx += status_badge(s, bx, y + 28, "expired", "Expired 34 days ago") + 14
    s.text(bx, y + 43, "Issued by Example Issuing CA 2", 12.5, fill=T["text2"])
    # actions
    ax = W - 24
    for lab, ic, pr in [("Validate", "nav-validate", True), ("Open in ASN.1 workbench", "nav-workbench", False)][::-1]:
        w = tw(lab, 13, 600 if pr else 400) + 46
        ax -= w
        button(s, ax, CY0 + 76, lab, icon=ic, primary=pr)
        ax -= 8
    y = CY0 + 118
    cw = W - x0 - 48
    # summary card
    s.rect(x0 + 24, y, cw, 236, fill=T["bg"], stroke=T["border"], rx=10)
    cx = x0 + 44
    cy = y + 30
    kv(s, cx, cy, "Subject", "CN=api.example.com, O=Example Corp, C=US", maxw=cw - 150)
    kv(s, cx, cy + 26, "Issuer", "CN=Example Issuing CA 2, O=Example Corp, C=US", maxw=cw - 150)
    kv(s, cx, cy + 52, "Key", "EC P-256")
    kv(s, cx + 260, cy + 52, "Signature", "ecdsa-with-SHA256", kw=80)
    kv(s, cx, cy + 78, "Serial", "4F:1C:93:0A:7E:22:D1:08", mono=True)
    # validity bar
    vy = cy + 104
    s.text(cx, vy + 12, "Validity", 12.5, fill=T["text2"])
    bx0, bx1 = cx + 110, x0 + 24 + cw - 24
    s.rect(bx0, vy + 4, bx1 - bx0, 10, fill=T["border"], rx=5)
    span_end = bx0 + (bx1 - bx0) * 0.74
    s.rect(bx0, vy + 4, span_end - bx0, 10, fill=PAT["brass"], rx=5, fop=0.8)
    s.line(bx1 - 6, vy - 2, bx1 - 6, vy + 20, PAT["crimson"], 2)
    s.text(bx0, vy + 34, "2026-02-15", 12, family="JetBrains Mono", fill=T["text2"])
    s.text(span_end, vy + 34, "2026-11-15", 12, family="JetBrains Mono", fill=T["text2"], anchor="middle")
    s.text(bx1, vy + 34, "Today", 12, fill=PAT["crimson"], anchor="end", weight=600)
    kv(s, cx, cy + 172, "SHA-256", "E9:C5:16:7E:FC:30:C6:3D:8A:42:0C:43:5A:F7:57:7E:E1:F6…", mono=True, maxw=cw - 150)
    kv(s, cx, cy + 196, "SHA-1", "3B:61:0F:9A:C4:7D:20:E8:11:5C:B2:93:AF:46:08:D1:72:EE:4C:90", mono=True, maxw=cw - 150)
    y += 256
    s.text(x0 + 24, y + 14, "Extensions", 14, weight=600)
    y += 26
    exts = [("Basic constraints", "critical", "Not a CA"), ("Key usage", "critical", "Digital signature"),
            ("Extended key usage", "", "TLS server, TLS client"), ("Subject alternative name", "", "DNS: api.example.com, DNS: api-v2.example.com"),
            ("Authority info access", "", "OCSP: http://ocsp.example.com"), ("CRL distribution points", "", "http://crl.example.com/issuing-ca-2.crl")]
    s.rect(x0 + 24, y, cw, 36 * len(exts), fill=T["bg"], stroke=T["border"], rx=10)
    for i, (nm, crit, val) in enumerate(exts):
        if i:
            s.line(x0 + 36, y + 0.5, x0 + 24 + cw - 12, y + 0.5, T["border"])
        s.icon("ui", "chevron-right", x0 + 36, y + 11, 14, T["muted"])
        s.tc(x0 + 56, y, 36, nm, 13, weight=600)
        if crit:
            badge(s, x0 + 230, y + 8, crit, PAT["rust"])
        s.tc(x0 + 310, y, 36, val, 12.5, fill=T["text2"], maxw=cw - 300)
        y += 36
    return finish(s)


CHAIN = [("cert-end-entity", "api.example.com", "Leaf", "expired", "Expired"),
         ("cert-intermediate-ca", "Example Issuing CA 2", "Intermediate CA", "valid", "Valid"),
         ("cert-root-ca", "Example Root CA", "Trust anchor (workspace)", "trusted", "Trusted")]

@screen
def m2_validate_light():
    T = LIGHT
    s = window(T, nav="Validate", nav_items=M2_NAV, tabs=[("X509.cer", False), ("chain.p7b", False)], active_tab=1,
               status_right="Validated at 2026-12-19 10:42 UTC · no network used")
    x0 = SIDE_W
    s.rect(x0, CY0, W - x0, 64, fill=T["bg"])
    s.line(x0, CY0 + 63.5, W, CY0 + 63.5, T["border"])
    y = CY0 + 18
    x = x0 + 20
    for lab, w, val, kind in [("Purpose", 120, "TLS server", "dd"), ("Hostname", 150, "api.example.com", "f"),
                              ("At", 80, "Now", "dd"), ("Trust", 200, "OS roots + workspace", "dd")]:
        x += s.tc(x, y, 28, lab, 12.5, fill=T["text2"]) + 8
        if kind == "dd":
            dropdown(s, x, y, w, val)
        else:
            field(s, x, y, w, val)
        x += w + 16
    button(s, W - 20 - (tw("Validate", 13, 600) + 46), y, "Validate", icon="nav-validate", primary=True)
    # left column: chain cards
    lx0, lx1 = x0 + 24, x0 + 404
    y = CY0 + 88
    s.text(lx0, y + 12, "Chain", 14, weight=600)
    s.text(lx0 + 50, y + 12, "built from chain.p7b and the workspace", 12.5, fill=T["text2"])
    y += 28
    for i, (ic, nm, role, st, stl) in enumerate(CHAIN):
        bad = st == "expired"
        s.rect(lx0, y, lx1 - lx0, 78, fill=T["bg"], stroke=PAT["brass"] if bad else T["border"], sw=1.5 if bad else 1, rx=10)
        s.parts[-1] = s.parts[-1].replace("/>", ' filter="url(#shs)"/>')
        s.icon("entity", ic, lx0 + 16, y + 18, 40, T["icon"])
        s.text(lx0 + 68, y + 32, nm, 14, weight=600)
        s.text(lx0 + 68, y + 52, role, 12.5, fill=T["text2"])
        status_badge(s, lx1 - 16 - 20 - tw(stl, 12.5, 600), y + 22, st, stl)
        y += 78
        if i < 2:
            s.line(lx0 + 36, y, lx0 + 36, y + 34, T["border2"], 2)
            s.circle(lx0 + 36, y + 17, 13, T["bg"], stroke=T["border2"])
            s.icon("ui", "chain", lx0 + 28, y + 9, 16, PAT["verdigris"])
            s.text(lx0 + 60, y + 22, "Signature verified", 12, fill=T["text2"])
            y += 34
    # result hero
    y += 22
    s.img(A + "/illustrations/validate-fail.svg", lx0 + 10, y, 150, 100)
    s.text(lx0 + 176, y + 40, "Validation failed", 18, weight=600, fill=PAT["crimson"])
    s.text(lx0 + 176, y + 62, "1 of 3 certificates has a problem.", 13, fill=T["text2"])
    button(s, lx0 + 176, y + 74, "Export report", icon="export")
    # right: report
    rx0, rx1 = x0 + 430, W - 24
    y = CY0 + 88
    s.text(rx0, y + 12, "Checks", 14, weight=600)
    s.text(rx0 + 58, y + 12, "for TLS server, at now", 12.5, fill=T["text2"])
    y += 28
    groups = [("api.example.com", [
        ("invalid", "Validity", "Expired on 2026-11-15 23:59:59 UTC, 34 days ago."),
        ("valid", "Signature", "Signed by Example Issuing CA 2 (ecdsa-with-SHA256)."),
        ("valid", "Key usage", "Digital signature is allowed."),
        ("valid", "Extended key usage", "TLS server is allowed."),
        ("valid", "Hostname", "api.example.com matches a DNS name in the SAN."),
        ("pending", "Revocation", "Not checked. No CRL for this issuer; fetch online…")]),
        ("Example Issuing CA 2", [
        ("valid", "Basic constraints", "CA, pathLenConstraint 0, and no CA below it."),
        ("valid", "Validity", "Valid until 2029-04-04."),
        ("valid", "Signature", "Signed by Example Root CA (sha256WithRSAEncryption).")]),
        ("Example Root CA", [("trusted", "Trust anchor", "Marked trusted in this workspace.")])]
    s.rect(rx0, y, rx1 - rx0, CY1 - 20 - y, fill=T["bg"], stroke=T["border"], rx=10)
    yy = y + 8
    for nm, checks in groups:
        s.rect(rx0 + 1, yy, rx1 - rx0 - 2, 30, fill=T["panel2"])
        s.tc(rx0 + 16, yy, 30, nm, 13, weight=600)
        yy += 32
        for st, ck, msg in checks:
            s.icon("status", st, rx0 + 16, yy + 8, 16)
            s.tc(rx0 + 42, yy, 32, ck, 13, weight=600 if st == "invalid" else 400,
                 fill=PAT["crimson"] if st == "invalid" else T["text"])
            s.tc(rx0 + 190, yy, 32, msg, 12.5, fill=T["text2"], maxw=rx1 - rx0 - 200)
            yy += 32
        yy += 6
    return finish(s)


KEYS = [("example-root-ca", "RSA", "4096", "2 certificates", "2025-01-12", ""),
        ("issuing-ca-2", "EC", "P-384", "1 certificate, 1 CRL", "2025-04-04", ""),
        ("api.example.com", "EC", "P-256", "1 certificate, 1 request", "2026-02-15", ""),
        ("intranet.example.com", "Ed25519", "–", "1 certificate", "2026-05-30", ""),
        ("mail.example.com", "RSA", "3072", "1 certificate", "2026-02-20", ""),
        ("legacy-signer", "DSA", "2048", "none", "2019-03-01", "verify only")]

@screen
def m3_keys_light():
    T = LIGHT
    s = window(T, nav="Keys", nav_items=M3_NAV, tabs=[("X509.cer", False)], workspace="example-pki",
               status_right="~/pki/example-pki · 6 keys · 7 certificates · 2 requests · 1 CRL")
    x0 = SIDE_W
    LX1 = SIDE_W + 600
    s.rect(x0, CY0, LX1 - x0, CY1 - CY0, fill=T["bg"])
    s.text(x0 + 20, CY0 + 32, "Keys", 18, weight=600)
    s.text(x0 + 20, CY0 + 52, "6 in example-pki", 12.5, fill=T["text2"])
    bx = LX1 - 20
    for lab, ic, pr in [("New key", "generate-key", True), ("Import", "import", False)]:
        w = tw(lab, 13, 600 if pr else 400) + 46
        bx -= w
        button(s, bx, CY0 + 18, lab, icon=ic, primary=pr)
        bx -= 8
    y = CY0 + 66
    banner(s, x0 + 20, y, LX1 - x0 - 40, "Private keys are stored unencrypted, with file permissions 0600.", PAT["steel"],
           icon="info", h=40, action="Got it")
    y += 52
    field(s, x0 + 20, y, 300, "", "Filter keys", icon="filter")
    y += 40
    cols = [(x0 + 20, "Name"), (x0 + 220, "Type"), (x0 + 300, "Size"), (x0 + 360, "Used by"), (LX1 - 100, "Created")]
    s.rect(x0, y, LX1 - x0, 24, fill=T["panel2"])
    s.line(x0, y + 23.5, LX1, y + 23.5, T["border"])
    for cx, lab in cols:
        s.tc(cx, y, 24, lab, 11.5, weight=600, fill=T["muted"])
    y += 28
    for nm, ty, sz, used, cr, note in KEYS:
        act = nm == "api.example.com"
        if act:
            s.rect(x0 + 4, y, LX1 - x0 - 8, 36, fill=T["navsel"], rx=6)
        s.icon("entity", "key-private", x0 + 20, y + 8, 20, T["icon"])
        s.tc(x0 + 48, y, 36, nm, 13, weight=600 if act else 400, maxw=160)
        s.tc(x0 + 220, y, 36, ty, 13)
        s.tc(x0 + 300, y, 36, sz, 13, family="JetBrains Mono")
        if note:
            badge(s, x0 + 360, y + 8, note, PAT["pewter"])
        else:
            s.tc(x0 + 360, y, 36, used, 12.5, fill=T["text2"], maxw=LX1 - 110 - x0 - 360)
        s.tc(LX1 - 100, y, 36, cr, 12.5, fill=T["text2"], family="JetBrains Mono")
        y += 38
    s.line(LX1 + 0.5, CY0, LX1 + 0.5, CY1, T["border"])
    # detail
    dx = LX1 + 1
    s.rect(dx, CY0, W - dx, CY1 - CY0, fill=T["panel2"])
    y = CY0 + 24
    s.icon("entity", "key-private", dx + 24, y, 44, T["icon"])
    s.text(dx + 80, y + 20, "api.example.com", 20, weight=600)
    s.text(dx + 80, y + 42, "EC P-256 private key", 13, fill=T["text2"])
    y += 70
    s.rect(dx + 24, y, W - dx - 48, 150, fill=T["bg"], stroke=T["border"], rx=10)
    kv(s, dx + 42, y + 30, "File", "keys/api.example.com.pem", kw=90, mono=True)
    kv(s, dx + 42, y + 56, "Permissions", "0600", kw=90, mono=True)
    kv(s, dx + 42, y + 82, "Format", "PKCS#8 PEM", kw=90)
    kv(s, dx + 42, y + 108, "SHA-256", "6D:0A:91:3C:EE:52:7B:F4:08:A1:…", kw=90, mono=True, maxw=W - dx - 160)
    kv(s, dx + 42, y + 134, "Comment", "Rotated Feb 2026", kw=90)
    y += 172
    s.text(dx + 24, y + 12, "Used by", 14, weight=600)
    y += 24
    for ic, nm, st in [("cert-end-entity", "api.example.com", "expired"), ("csr", "api.example.com (renewal)", None)]:
        s.rect(dx + 24, y, W - dx - 48, 40, fill=T["bg"], stroke=T["border"], rx=8)
        s.icon("entity", ic, dx + 36, y + 10, 20, T["icon"])
        s.tc(dx + 64, y, 40, nm, 13)
        if st:
            s.icon("status", st, W - 52, y + 12, 16)
        y += 48
    y += 14
    button(s, dx + 24, y, "Export…", icon="export")
    button(s, dx + 24 + tw("Export…", 13) + 54, y, "Export public key", icon="key-public" if False else "export")
    y += 44
    s.rect(dx + 24, y, tw("Delete key…", 13) + 46, 28, fill="none", stroke=PAT["crimson"], rx=6, op=0.6)
    s.icon("ui", "delete", dx + 36, y + 6, 16, PAT["crimson"])
    s.tc(dx + 58, y, 28, "Delete key…", 13, fill=PAT["crimson"])
    return finish(s)


@screen
def m3_new_cert_light():
    T = LIGHT
    s = window(T, nav="Certificates", nav_items=M3_NAV, tabs=[("X509.cer", False)], workspace="example-pki",
               status_right="~/pki/example-pki · 6 keys · 7 certificates · 2 requests · 1 CRL")
    cert_list(s, SIDE_W, CY0, W, CY1, sel=None, sub="7 in example-pki", new=True)
    # side panel
    PW = 470
    px = W - PW
    s.rect(SIDE_W, CY0, W - SIDE_W, CY1 - CY0, fill=T["overlay"], fop=0.10)
    s.rect(px, CY0, PW, CY1 - CY0, fill=T["bg"])
    s.parts[-1] = s.parts[-1].replace("/>", ' filter="url(#sh)"/>')
    s.line(px + 0.5, CY0, px + 0.5, CY1, T["border"])
    x = px + 24
    y = CY0 + 18
    s.text(x, y + 20, "New certificate", 18, weight=600)
    iconbtn(s, W - 44, y + 2, "close")
    y += 40
    # stepper
    steps = ["Subject", "Extensions", "Sign"]
    sx = x
    for i, st in enumerate(steps):
        act = i == 0
        s.circle(sx + 11, y + 11, 11, PAT["rust"] if act else T["btn"], stroke=None if act else T["btn_border"])
        s.text(sx + 11, y + 15.5, str(i + 1), 12, weight=600, fill="#FFFFFF" if act else T["text2"], anchor="middle")
        sx += 28 + s.text(sx + 28, y + 15.5, st, 13, weight=600 if act else 400, fill=T["text"] if act else T["text2"])
        if i < 2:
            s.line(sx + 10, y + 11, sx + 40, y + 11, T["border2"])
            sx += 50
    y += 40
    def lab(t, yy):
        s.text(x, yy + 12, t, 12.5, fill=T["text2"])
    lab("Template", y)
    dropdown(s, x, y + 18, 180, "TLS server", icon="nav-templates")
    button(s, x + 190, y + 18, "Apply all")
    iconbtn(s, x + 190 + tw("Apply all", 13) + 32, y + 18, "more")
    y += 58
    lab("Start from", y)
    y += 20
    for i, t in enumerate(["Certificate request", "Scratch"]):
        cx = x + i * 190
        s.circle(cx + 8, y + 10, 8, T["field"], stroke=T["sel"] if i == 1 else T["field_border"], sw=1.5)
        if i == 1:
            s.circle(cx + 8, y + 10, 4, T["sel"])
        s.tc(cx + 24, y, 20, t, 13)
    y += 34
    lab("Key", y)
    dropdown(s, x, y + 18, 270, "api.example.com (EC P-256)", icon=None)
    button(s, x + 280, y + 18, "Generate…", icon="generate-key")
    y += 58
    lab("Subject", y)
    y += 20
    for k, v in [("CN", "api.example.com"), ("O", "Example Corp"), ("C", "US")]:
        s.tc(x, y, 28, k, 12.5, fill=T["muted"], family="JetBrains Mono")
        field(s, x + 34, y, PW - 48 - 34 - 40, v, focus=(k == "CN"))
        iconbtn(s, W - 60, y, "minus")
        y += 34
    s.icon("ui", "plus", x + 34, y + 6, 16, PAT["steel"])
    s.tc(x + 56, y, 28, "Add attribute", 13, fill=PAT["steel"])
    y += 40
    lab("Validity", y)
    y += 20
    field(s, x, y, 70, "1", mono=True)
    dropdown(s, x + 78, y, 100, "years")
    s.tc(x + 192, y, 28, "from", 12.5, fill=T["text2"])
    field(s, x + 230, y, 150, "2026-12-19", icon="calendar", mono=True)
    y += 38
    checkbox(s, x, y + 2, True, "Start and end at midnight UTC")
    y += 34
    lab("Signed by", y)
    dropdown(s, x, y + 18, 270, "Example Issuing CA 2", icon=None)
    dropdown(s, x + 280, y + 18, 138, "SHA-256")
    # footer
    fy = CY1 - 56
    s.line(px, fy + 0.5, W, fy + 0.5, T["border"])
    button(s, W - 24 - (tw("Next: extensions", 13, 600) + 24), fy + 14, "Next: extensions", primary=True)
    button(s, W - 24 - (tw("Next: extensions", 13, 600) + 24) - 8 - (tw("Cancel", 13) + 24), fy + 14, "Cancel")
    return finish(s)


# ---------- anatomy (annotated workbench) ----------

ANATOMY = [(1, 100, 560, "Sidebar"), (2, 640, CY0 - 18, "Document tabs"), (3, 900, CY0 + 22, "Document toolbar"),
           (4, 470, 730, "Tree"), (5, 900, CY0 + TB_H + 15, "Hex view"), (6, 1180, 700, "Details"), (7, 640, CY1 + 12, "Status bar"),
           (8, W - 172, CY0 - 18, "Command palette")]

@screen
def anatomy_light():
    s = workbench(LIGHT)
    regions = [(4, 32, SIDE_W - 8, CY1 - 36), (SIDE_W + 2, TITLE_H + 2, W - SIDE_W - 160, TAB_H - 4),
               (SIDE_W + 2, CY0 + 2, W - SIDE_W - 4, TB_H - 4), (SIDE_W + 2, CY0 + TB_H + 2, TREE_X1 - SIDE_W - 4, CY1 - CY0 - TB_H - 4),
               (TREE_X1 + 3, CY0 + TB_H + 2, W - TREE_X1 - 6, 470 - CY0 - TB_H - 4), (TREE_X1 + 3, 473, W - TREE_X1 - 6, CY1 - 476),
               (2, CY1 + 2, W - 4, STATUS_H - 4), (W - 152, TITLE_H + 3, 144, 30)]
    for (x, y, w, h) in regions:
        s.rect(x, y, w, h, fill="none", stroke=PAT["rust"], sw=2, rx=6, dash="6 4")
    for n, cx, cy, _ in ANATOMY:
        s.circle(cx, cy, 15, PAT["rust"], stroke="#FFFFFF", sw=2.5)
        s.text(cx, cy + 5.5, str(n), 15, weight=600, fill="#FFFFFF", anchor="middle")
    return finish(s)


# ---------- design language & iconography sheets (not app screens) ----------

def sheet(w, h, T=LIGHT):
    s = SVG(w, h, T)
    s.shadow_def()
    return s

@screen
def design_palette():
    s = sheet(1600, 520)
    sw = [("rust", "#C8512B", "Tag bytes, brand, primary buttons"), ("steel", "#4F74A8", "Length bytes, selection, SEQUENCE"),
          ("verdigris", "#2E937F", "Value bytes, strings, valid"), ("brass", "#B98A26", "Time, warnings, expired"),
          ("bluing", "#7461B5", "Context / application / private tags"), ("teal", "#237A8A", "OBJECT IDENTIFIER"),
          ("slate", "#5E6B80", "BIT / OCTET STRING, secondary text"), ("pewter", "#8A93A3", "NULL, unknown, pending"),
          ("crimson", "#CF3A4C", "Errors, invalid, revoked, malformed"), ("iron", "#1A1F29", "Dark surface, ink")]
    cw = 1600 / 5
    for i, (nm, hx, role) in enumerate(sw):
        x = (i % 5) * cw
        y = (i // 5) * 260
        s.rect(x + 8, y + 8, cw - 16, 150, fill=hx, rx=14, stroke="#4A5568" if nm == "iron" else None, sw=2)
        if i < 3:
            s.text(x + 26, y + 40, ["TAG", "LENGTH", "VALUE"][i], 15, weight=600, fill="#FFFFFF", op=0.9)
        s.text(x + 14, y + 192, nm.capitalize(), 22, weight=600, fill="#F1F3F6")
        s.text(x + cw - 14, y + 192, hx, 18, family="JetBrains Mono", fill="#AEB6C4", anchor="end")
        s.text(x + 14, y + 222, role, 15.5, fill="#AEB6C4", maxw=cw - 28)
    return s

@screen
def design_type():
    s = sheet(1600, 560)
    s.rect(0, 0, 1600, 560, fill="#FFFFFF", rx=16)
    s.text(48, 70, "Inter", 15, weight=600, fill=PAT["slate"])
    s.text(48, 130, "Open ASN.1 data", 46, weight=600, fill=PAT["iron"])
    s.text(48, 178, "Drop a file here, paste PEM, Base64 or hex, or open a sample.", 22, fill=PAT["slate"])
    s.text(48, 222, "SemiBold 600 for titles, tabs and labels. Regular 400 for body and values.", 17, fill=PAT["pewter"])
    s.line(48, 262, 1552, 262, "#E3E7ED")
    s.text(48, 312, "JetBrains Mono", 15, weight=600, fill=PAT["slate"])
    y = 352
    s.rect(48, y - 4, 1504, 42, fill="#F7F8FA", rx=8)
    hexrow = "30 82 01 91 30 81 FB A0  03 02 01 02 02 01 01 30"
    x = 64
    for i, b in enumerate(hexrow.split(" ")):
        if not b:
            x += 12
            continue
        col = PAT["rust"] if i == 0 else PAT["steel"] if i in (1, 2, 3) else PAT["verdigris"]
        s.rect(x - 3, y + 1, 31, 30, fill=col, fop=0.25, rx=3)
        s.text(x, y + 24, b, 20, family="JetBrains Mono", fill=PAT["iron"])
        x += 37
    s.text(x + 30, y + 24, "0...0..........0", 20, family="JetBrains Mono", fill=PAT["slate"])
    s.text(48, 440, "    0:d=0  hl=4 l= 401 cons: SEQUENCE", 20, family="JetBrains Mono", fill=PAT["iron"], space=True)
    s.text(48, 472, "   48:d=3  hl=2 l=  13 prim: UTCTIME           :070112231234Z", 20, family="JetBrains Mono", fill=PAT["iron"], space=True)
    s.text(48, 520, "Hex view, dumps, offsets, OIDs and paths such as tbsCertificate.validity.notBefore.", 17, fill=PAT["pewter"])
    return s

@screen
def iconography():
    s = sheet(1600, 860)
    s.rect(0, 0, 1600, 860, fill="#F3F5F8", rx=16)
    T = LIGHT
    ui = ["nav-workbench", "nav-keys", "nav-certificates", "nav-requests", "nav-crls", "nav-templates", "nav-validate",
          "nav-tools", "settings", "open", "save", "save-as", "import", "export", "recent", "samples", "copy", "cut", "paste",
          "delete", "undo", "redo", "edit", "add-child", "expand-all", "collapse-all", "search", "filter", "parse-nested",
          "hex-view", "text-dump", "hash", "convert", "compare", "oid-dictionary", "schema-modules", "sign", "generate-key",
          "renew", "revoke", "chain", "chain-broken", "trust-anchor", "fetch-online", "fingerprint-id", "command",
          "theme-light", "theme-dark"]
    s.text(40, 52, "UI icons", 20, weight=600, fill=PAT["iron"])
    s.text(140, 52, "76 in all, 24 px grid, 1.6 stroke, drawn in the theme foreground", 15, fill=PAT["slate"])
    per = 24
    for i, nm in enumerate(ui):
        x = 40 + (i % per) * 63.8
        y = 78 + (i // per) * 64
        s.rect(x, y, 52, 52, fill="#FFFFFF", rx=10)
        s.icon("ui", nm, x + 12, y + 12, 28, "#2B3240")
    y0 = 230
    s.text(40, y0 + 24, "Entity icons", 20, weight=600, fill=PAT["iron"])
    s.text(178, y0 + 24, "lists and detail headers", 15, fill=PAT["slate"])
    ents = ["cert-root-ca", "cert-intermediate-ca", "cert-end-entity", "cert-self-signed", "key-private", "key-public", "csr",
            "crl", "template", "pkcs12-bundle", "asn1-document"]
    labels = ["Root CA", "Intermediate", "End entity", "Self-signed", "Private key", "Public key", "Request", "CRL", "Template",
              "PKCS#12", "ASN.1 doc"]
    for i, (nm, lb) in enumerate(zip(ents, labels)):
        x = 40 + i * 139
        s.rect(x, y0 + 44, 128, 110, fill="#FFFFFF", rx=12)
        s.icon("entity", nm, x + 40, y0 + 58, 48, "#2B3240")
        s.text(x + 64, y0 + 136, lb, 14, fill=PAT["slate"], anchor="middle")
    y0 = 430
    s.text(40, y0 + 24, "Node chips", 20, weight=600, fill=PAT["iron"])
    s.text(166, y0 + 24, "one per ASN.1 type family, in the tree view", 15, fill=PAT["slate"])
    nodes = [("sequence", "SEQUENCE"), ("set", "SET"), ("encapsulated", "Encapsulated"), ("context", "[n] context"),
             ("application", "[APPLICATION]"), ("private", "[PRIVATE n]"), ("integer", "INTEGER"), ("enumerated", "ENUMERATED"),
             ("boolean", "BOOLEAN"), ("real", "REAL"), ("oid", "OID"), ("string", "Strings"), ("time", "Times"),
             ("bit-string", "BIT STRING"), ("octet-string", "OCTET STRING"), ("null", "NULL"), ("unknown", "Unknown tag"),
             ("malformed", "Malformed")]
    for i, (nm, lb) in enumerate(nodes):
        x = 40 + (i % 9) * 168.5
        y = y0 + 44 + (i // 9) * 62
        s.rect(x, y, 160, 52, fill="#FFFFFF", rx=10)
        s.icon("node", nm, x + 12, y + 12, 28)
        s.text(x + 50, y + 31, lb, 14, fill=PAT["iron"], maxw=106)
    y0 = 640
    s.text(40, y0 + 24, "Status badges", 20, weight=600, fill=PAT["iron"])
    s.text(190, y0 + 24, "validation results, chain links, list rows", 15, fill=PAT["slate"])
    sts = ["valid", "invalid", "revoked", "expired", "not-yet-valid", "untrusted", "trusted", "warning", "unsupported", "info", "pending"]
    for i, nm in enumerate(sts):
        x = 40 + i * 139
        s.rect(x, y0 + 44, 128, 110, fill="#FFFFFF", rx=12)
        s.icon("status", nm, x + 46, y0 + 60, 36)
        s.text(x + 64, y0 + 134, nm.replace("-", " ").capitalize(), 14, fill=PAT["slate"], anchor="middle")
    return s
