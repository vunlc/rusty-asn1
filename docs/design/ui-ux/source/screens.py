import sys, subprocess, os
from mock import *
from workbench import *

OUT = os.path.dirname(os.path.abspath(__file__)) + "/out"
os.makedirs(OUT + "/svg", exist_ok=True)
os.makedirs(OUT + "/png", exist_ok=True)
SCREENS = {}

def screen(fn):
    SCREENS[fn.__name__] = fn
    return fn


def empty_state(s, x0, y0, x1, y1):
    T = s.T
    cx = (x0 + x1) / 2
    cy = (y0 + y1) / 2 - 40
    s.img(A + "/illustrations/empty-workbench.svg", cx - 150, cy - 170, 300, 200)
    s.text(cx, cy + 66, "Open ASN.1 data", 22, weight=600, anchor="middle")
    s.text(cx, cy + 96, "Drop a file here, paste PEM, Base64 or hex, or open a sample.", 14, fill=T["text2"], anchor="middle")
    labels = [("Open file…", "open", True), ("Paste text", "paste", False), ("Samples", "samples", False)]
    ws = [tw(l, 13, 600 if p else 400) + 46 for l, _, p in labels]
    tot = sum(ws) + 10 * 2
    bx = cx - tot / 2
    for (l, ic, p), w in zip(labels, ws):
        button(s, bx, cy + 124, l, icon=ic, primary=p, h=34)
        bx += w + 10
    # recent files
    ry = cy + 194
    s.text(cx - 170, ry, "Recent", 12.5, weight=600, fill=T["text2"])
    ry += 12
    for name, where in [("X509.cer", "~/Downloads"), ("server-chain.pem", "~/work/certs"), ("PKCS12.pfx", "~/Desktop")]:
        s.rect(cx - 176, ry, 352, 30, fill=T["hover"] if name == "X509.cer" else "none", rx=6)
        s.icon("ui", "recent", cx - 166, ry + 7, 16, T["muted"])
        s.tc(cx - 142, ry, 30, name, 13)
        s.tc(cx + 166, ry, 30, where, 12.5, fill=T["muted"], anchor="end")
        ry += 32


@screen
def empty_light():
    s = window(LIGHT, tabs=[], status_right="No document open")
    empty_state(s, SIDE_W, CY0, W, CY1)
    return finish(s)

@screen
def empty_dark():
    s = window(DARK, tabs=[], status_right="No document open")
    empty_state(s, SIDE_W, CY0, W, CY1)
    return finish(s)

@screen
def workbench_light():
    return finish(workbench(LIGHT))

@screen
def workbench_dark():
    return finish(workbench(DARK))


def render(names=None):
    for k, fn in SCREENS.items():
        if names and k not in names:
            continue
        s = fn()
        sp = f"{OUT}/svg/{k}.svg"
        s.save(sp)
        subprocess.run([os.path.expanduser("~/.cargo/bin/resvg"), "--use-fonts-dir", A + "/fonts", "-z", "2",
                        sp, f"{OUT}/png/{k}.png"], check=True)
        print("rendered", k)

if __name__ == "__main__":
    import importlib
    import screens as S
    for mod in ["screens2", "screens3"]:
        if os.path.exists(os.path.dirname(os.path.abspath(__file__)) + f"/{mod}.py"):
            importlib.import_module(mod)
    S.render(sys.argv[1:] or None)
