#!/usr/bin/env python3
"""Generate every icon and image used by Rusty ASN.1.

The SVGs written to assets/ are the shipped artefacts; this script is their
source. Edit glyphs here, re-run, and commit both.

    python3 tools/gen_assets.py            # write SVGs + preview sheets
    python3 tools/gen_assets.py --raster   # also PNG / .icns / .ico (needs `resvg` on PATH)

Design language ("Patina")
  * TLV colours: tag = rust, length = steel, value = verdigris (match the hex view).
  * UI icons:     24x24 grid, 1.6 stroke, round caps/joins, `currentColor`.
  * Node chips:   16x16 filled tiles, white glyph, colour = ASN.1 type family.
  * Status:       16x16 filled discs, white glyph.
  * Entity:       24x24, `currentColor` body + one palette accent.
"""
from __future__ import annotations

import math
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"

# --------------------------------------------------------------------------
# Palette
# --------------------------------------------------------------------------
P = {
    "iron": "#1A1F29",      # dark base / ink
    "iron_hi": "#2B3343",
    "rust": "#C8512B",      # tag, brand accent, integers
    "rust_hi": "#E06A3A",
    "rust_lo": "#A8401F",
    "steel": "#4F74A8",     # length, constructed types, info
    "verdigris": "#2E937F", # value, strings, success
    "brass": "#B98A26",     # time, warnings, expiry
    "bluing": "#7461B5",    # context / application / private tags
    "teal": "#237A8A",      # object identifiers
    "slate": "#5E6B80",     # binary data
    "pewter": "#8A93A3",    # null / unknown / neutral
    "crimson": "#CF3A4C",   # errors, revoked, invalid
    "steel_paper": "#EEF1F5",  # light surface
    "frost": "#E6E9EF",     # light text on dark
}
# Brighter TLV trio for use on the dark app-icon tile
ICON_TAG, ICON_LEN, ICON_VAL = "#D65C31", "#5F87C2", "#38AC93"


def write(path: Path, svg: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(svg.strip() + "\n")


# --------------------------------------------------------------------------
# UI icons — 24x24, stroke currentColor
# --------------------------------------------------------------------------
def p(d: str) -> str:
    return f'<path d="{d}"/>'


def dot(cx, cy, r=1.1) -> str:
    return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="currentColor" stroke="none"/>'


CERT_BODY = "M11 18H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v6"
DOC = "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z M14 3v5h5"

UI: dict[str, str] = {
    # ---- navigation ----
    "nav-workbench": (
        '<rect x="3" y="3" width="9" height="4.5" rx="1.2"/>' + p("M6 3v4.5")
        + p("M7 7.5V18.2h4 M7 12.7h4")
        + '<rect x="11" y="10.5" width="10" height="4.5" rx="1.2"/>' + p("M14 10.5V15")
        + '<rect x="11" y="16" width="7" height="4.5" rx="1.2"/>' + p("M14 16v4.5")
    ),
    "nav-keys": '<circle cx="8" cy="15.5" r="4.5"/>' + p("M11.2 12.3 20 3.5 M16.5 7l2.5 2.5 M14 9.5l2 2"),
    "nav-certificates": p(CERT_BODY + " M7 8.5h10 M7 12h5") + '<circle cx="17" cy="16" r="3"/>' + p("M15.4 18.6 15 22l2-1.1 2 1.1-.4-3.4"),
    "nav-requests": p(CERT_BODY + " M7 8.5h10 M7 12h5 M14 17h7 M18.5 14.5 21 17l-2.5 2.5"),
    "nav-crls": p("M4 6h11 M4 11h11 M4 16h6") + p("M15 15l5 5 M20 15l-5 5"),
    "nav-templates": '<rect x="3" y="4" width="18" height="16" rx="2" stroke-dasharray="3.2 2.6"/>' + p("M7 9h10 M7 13h6"),
    "nav-validate": p("M12 3l7.5 3v5.2c0 4.6-3.1 8.3-7.5 9.8-4.4-1.5-7.5-5.2-7.5-9.8V6z M8.8 12.2l2.2 2.2 4.3-4.4"),
    "nav-tools": '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/><circle cx="17" cy="7" r="3.6"/>',
    "settings": p("M4 6h9 M17 6h3 M4 12h3 M11 12h9 M4 18h11 M19 18h1")
    + '<circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
    # ---- file ----
    "open": p("M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"),
    "new-file": p(DOC + " M12 11v6 M9 14h6"),
    "save": p("M6 4h10l4 4v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z M8 4v4h7V4 M7 20v-6h10v6"),
    "save-as": p("M5 3h8l3 3v4 M10 19H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2 M7 3v3h5V3 M14 21v-2.5l5.5-5.5 2.5 2.5-5.5 5.5z"),
    "import": p("M12 3v12 M8 11l4 4 4-4 M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"),
    "export": p("M12 15V3 M8 7l4-4 4 4 M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"),
    "recent": p("M3.5 12a8.5 8.5 0 1 0 2.6-6.1 M3.5 4v5h5 M12 7.5V12l3 2"),
    "samples": p("M9 3h6 M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3 M7.3 15h9.4"),
    "drop-file": p(DOC + " M12 11v6 M9.5 14.5 12 17l2.5-2.5"),
    # ---- edit ----
    "copy": '<rect x="8" y="8" width="12" height="12" rx="2"/>' + p("M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"),
    "cut": '<circle cx="6" cy="18" r="3"/><circle cx="18" cy="18" r="3"/>' + p("M8.1 15.9 19 4 M15.9 15.9 5 4"),
    "paste": '<rect x="5" y="4.5" width="14" height="16.5" rx="2"/><rect x="9" y="2.5" width="6" height="4" rx="1"/>' + p("M9 12h6 M9 16h4"),
    "delete": p("M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13 M10 11v5 M14 11v5"),
    "undo": p("M9 14 4 9l5-5 M4 9h10.5a5.5 5.5 0 0 1 0 11H11"),
    "redo": p("M15 14l5-5-5-5 M20 9H9.5a5.5 5.5 0 0 0 0 11H13"),
    "edit": p("M4 20h4L19 9l-4-4L4 16z M13 7l4 4"),
    "add-child": p("M5 3v8a3 3 0 0 0 3 3h3") + '<rect x="12" y="10" width="9" height="8" rx="1.5"/>' + p("M16.5 12v4 M14.5 14h4"),
    "insert-before": '<rect x="4" y="13" width="16" height="7" rx="1.5"/>' + p("M12 3v7 M8.5 6.5h7"),
    "insert-after": '<rect x="4" y="4" width="16" height="7" rx="1.5"/>' + p("M12 14v7 M8.5 17.5h7"),
    "expand-all": p("M7 15l5 5 5-5 M7 9l5-5 5 5"),
    "collapse-all": p("M7 20l5-5 5 5 M7 4l5 5 5-5"),
    "search": '<circle cx="11" cy="11" r="7"/>' + p("M20 20l-4-4"),
    "filter": p("M3 5h18l-7 8v6l-4 2v-8z"),
    "sort": p("M7 4v16 M4 7l3-3 3 3 M17 20V4 M14 17l3 3 3-3"),
    # ---- asn.1 tools ----
    "parse-nested": '<rect x="3" y="3" width="18" height="18" rx="2.5"/><rect x="8" y="8" width="8" height="8" rx="1.2" stroke-dasharray="2.2 1.8"/>',
    "hex-view": '<rect x="3" y="4" width="18" height="16" rx="2"/>' + p("M8.5 4v16 M3 9.3h18 M3 14.6h18 M14.5 9.3v10.7"),
    "text-dump": p(DOC + " M8.5 12h7 M8.5 15.5h7 M8.5 19h4"),
    "hash": p("M9.5 4 8 20 M16 4l-1.5 16 M4.5 9h15.5 M4 15h15.5"),
    "convert": p("M4 8h13 M14 5l3 3-3 3 M20 16H7 M10 13l-3 3 3 3"),
    "compare": '<rect x="3" y="4" width="7.5" height="16" rx="1.5"/><rect x="13.5" y="4" width="7.5" height="16" rx="1.5"/>'
    + p("M5.5 8.5h2.5 M5.5 12h2.5 M16 8.5h2.5 M16 12h2.5 M16 15.5h2.5"),
    "oid-dictionary": p("M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5z M5 19.5A1.5 1.5 0 0 0 6.5 21H19v-3 M9 10.5h6")
    + dot(9, 10.5) + dot(12, 10.5) + dot(15, 10.5),
    "schema-modules": p("M12 3 3.5 7.5 12 12l8.5-4.5z M3.5 12 12 16.5l8.5-4.5 M3.5 16.5 12 21l8.5-4.5"),
    # ---- pki actions ----
    "sign": p("M12 3 6.5 9l2 8h7l2-8z M12 3v6.5 M5 21h14") + '<circle cx="12" cy="11" r="1.5"/>',
    "generate-key": '<circle cx="8" cy="16" r="4.5"/>' + p("M11.2 12.8 17.5 6.5 M14.5 9.5l2 2 M19.5 2.5v4 M17.5 4.5h4"),
    "renew": p("M20 12a8 8 0 0 1-14.3 4.9 M4 12a8 8 0 0 1 14.3-4.9 M18.5 3v4.5H14 M5.5 21v-4.5H10"),
    "revoke": '<circle cx="12" cy="12" r="8.5"/>' + p("M6 6l12 12"),
    "chain": p("M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1 M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1"),
    "chain-broken": p("M15.5 13.2l3.2-3.2a4 4 0 0 0-5.66-5.66L9.8 7.5 M8.5 10.8 5.3 14a4 4 0 0 0 5.66 5.66l3.2-3.2 M4 4l3 3 M20 20l-3-3"),
    "trust-anchor": '<circle cx="12" cy="5" r="2"/>' + p("M12 7v14 M8.5 11h7 M5 13.5v.5a7 7 0 0 0 14 0v-.5"),
    "fetch-online": '<circle cx="12" cy="12" r="9"/>' + p("M3 12h18 M12 3a14 14 0 0 1 0 18 M12 3a14 14 0 0 0 0 18"),
    "fingerprint-id": p("M5 9.5a7 7 0 0 1 14 0v2 M8 20a10 10 0 0 0 1.5-5.5V10a2.5 2.5 0 0 1 5 0v4 M12 10v4.5a13 13 0 0 1-1.5 6 M16.5 15.5c-.2 1.8-.7 3.4-1.4 4.8 M5 13.5v1"),
    "subject": '<circle cx="12" cy="8" r="4"/>' + p("M4 21a8 8 0 0 1 16 0"),
    "server": '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/>' + dot(7, 7.5) + dot(7, 16.5),
    "code-sign": p("M8 8l-4 4 4 4 M16 8l4 4-4 4 M13.5 5l-3 14"),
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/>' + p("M3.5 6.5 12 13l8.5-6.5"),
    "calendar": '<rect x="3" y="5" width="18" height="16" rx="2"/>' + p("M3 10h18 M8 3v4 M16 3v4"),
    "clock": '<circle cx="12" cy="12" r="9"/>' + p("M12 7v5l3 2"),
    "lock": '<rect x="5" y="11" width="14" height="10" rx="2"/>' + p("M8 11V7a4 4 0 0 1 8 0v4"),
    "unlock": '<rect x="5" y="11" width="14" height="10" rx="2"/>' + p("M8 11V7a4 4 0 0 1 7.6-1.7"),
    "eye": p("M2.5 12S6 5 12 5s9.5 7 9.5 7-3.5 7-9.5 7S2.5 12 2.5 12z") + '<circle cx="12" cy="12" r="3"/>',
    # ---- chrome ----
    "command": p("M15 6v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3V6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3"),
    "theme-light": '<circle cx="12" cy="12" r="4"/>' + p("M12 2.5v2 M12 19.5v2 M2.5 12h2 M19.5 12h2 M5.3 5.3l1.4 1.4 M17.3 17.3l1.4 1.4 M5.3 18.7l1.4-1.4 M17.3 6.7l1.4-1.4"),
    "theme-dark": p("M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"),
    "sidebar": '<rect x="3" y="4" width="18" height="16" rx="2"/>' + p("M9 4v16"),
    "pin": p("M9 3h6 M10 3v6l-4 4v2h12v-2l-4-4V3 M12 15v6"),
    "close": p("M6 6l12 12 M18 6 6 18"),
    "plus": p("M12 5v14 M5 12h14"),
    "minus": p("M5 12h14"),
    "check": p("M5 12.5l4.5 4.5L19 7"),
    "chevron-right": p("M9 6l6 6-6 6"),
    "chevron-down": p("M6 9l6 6 6-6"),
    "more": dot(6, 12, 1.5) + dot(12, 12, 1.5) + dot(18, 12, 1.5),
    "refresh": p("M20 12a8 8 0 1 1-2.3-5.6 M20 4v5h-5"),
    "external-link": p("M14 4h6v6 M20 4l-9 9 M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"),
    "info": '<circle cx="12" cy="12" r="9"/>' + p("M12 11v5.5") + dot(12, 7.8, 1.2),
    "warning": p("M10.3 4.2a2 2 0 0 1 3.4 0l7.6 13a2 2 0 0 1-1.7 3H4.4a2 2 0 0 1-1.7-3z M12 9.5v4") + dot(12, 16.8, 1.2),
    "error": '<circle cx="12" cy="12" r="9"/>' + p("M9 9l6 6 M15 9l-6 6"),
}

UI_GROUPS = [
    ("Navigation", ["nav-workbench", "nav-keys", "nav-certificates", "nav-requests", "nav-crls", "nav-templates", "nav-validate", "nav-tools", "settings"]),
    ("File", ["open", "new-file", "save", "save-as", "import", "export", "recent", "samples", "drop-file"]),
    ("Edit", ["copy", "cut", "paste", "delete", "undo", "redo", "edit", "add-child", "insert-before", "insert-after", "expand-all", "collapse-all", "search", "filter", "sort"]),
    ("ASN.1 tools", ["parse-nested", "hex-view", "text-dump", "hash", "convert", "compare", "oid-dictionary", "schema-modules"]),
    ("Certificates", ["sign", "generate-key", "renew", "revoke", "chain", "chain-broken", "trust-anchor", "fetch-online", "fingerprint-id", "subject", "server", "code-sign", "mail", "calendar", "clock", "lock", "unlock", "eye"]),
    ("Chrome", ["command", "theme-light", "theme-dark", "sidebar", "pin", "close", "plus", "minus", "check", "chevron-right", "chevron-down", "more", "refresh", "external-link", "info", "warning", "error"]),
]


def ui_svg(body: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
        f"{body}</svg>"
    )


# --------------------------------------------------------------------------
# Entity icons — 24x24, currentColor body + one accent
# --------------------------------------------------------------------------
def seal(cx, cy, r, fill, inner="") -> str:
    return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}" stroke="none"/>{inner}'


def white(d: str, w=1.4) -> str:
    return f'<path d="{d}" stroke="#FFFFFF" stroke-width="{w}"/>'


def cert_with(accent: str, glyph: str = "") -> str:
    return (
        p(CERT_BODY + " M7 8.5h10 M7 12h5")
        + p("M15.4 18.6 15 22l2-1.1 2 1.1-.4-3.4")
        + seal(17, 16, 3.6, accent) + glyph
    )


ENTITY: dict[str, str] = {
    "cert-root-ca": cert_with(P["rust"], white("M15.4 16.9l.6-2 1 1 1-1 .6 2z", 1.0)),
    "cert-intermediate-ca": cert_with(P["steel"], white("M15.6 16h2.8 M17 14.6v2.8", 1.2)),
    "cert-end-entity": cert_with(P["verdigris"]),
    "cert-self-signed": cert_with(P["bluing"], white("M18.4 15.2a1.6 1.6 0 1 0 .1 1.6", 1.1)),
    "key-private": '<circle cx="8" cy="15.5" r="4.5"/>' + p("M11.2 12.3 20 3.5 M16.5 7l2.5 2.5 M14 9.5l2 2")
    + seal(8, 15.5, 2.2, P["rust"]),
    "key-public": '<circle cx="8" cy="15.5" r="4.5"/>' + p("M11.2 12.3 20 3.5 M16.5 7l2.5 2.5 M14 9.5l2 2")
    + f'<circle cx="8" cy="15.5" r="2" stroke="{P["steel"]}" stroke-width="1.6"/>',
    "csr": p(CERT_BODY + " M7 8.5h10 M7 12h5") + seal(17.5, 17, 4.2, P["brass"])
    + white("M15.6 17h3.6 M17.8 15.6l1.4 1.4-1.4 1.4", 1.3),
    "crl": p("M4 6h11 M4 11h11 M4 16h6") + seal(17.5, 17, 4.2, P["crimson"]) + white("M16 15.5l3 3 M19 15.5l-3 3", 1.3),
    "template": '<rect x="3" y="4" width="18" height="16" rx="2" stroke-dasharray="3.2 2.6"/>' + p("M7 9h10 M7 13h6")
    + seal(17, 16.5, 3, P["slate"]),
    "pkcs12-bundle": '<rect x="3" y="7" width="18" height="13" rx="2"/>' + p("M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2")
    + seal(12, 13.5, 3.2, P["rust"]) + white("M10.6 13.5h2.8 M12 12.1v2.8", 1.2),
    "asn1-document": p(DOC)
    + f'<rect x="7.5" y="11" width="2.2" height="2.2" rx=".5" fill="{ICON_TAG}" stroke="none"/>'
    + f'<rect x="10.3" y="11" width="2.2" height="2.2" rx=".5" fill="{ICON_LEN}" stroke="none"/>'
    + f'<rect x="13.1" y="11" width="3.4" height="2.2" rx=".5" fill="{ICON_VAL}" stroke="none"/>'
    + f'<rect x="9.5" y="15" width="2.2" height="2.2" rx=".5" fill="{ICON_TAG}" stroke="none"/>'
    + f'<rect x="12.3" y="15" width="2.2" height="2.2" rx=".5" fill="{ICON_LEN}" stroke="none"/>',
}

# --------------------------------------------------------------------------
# Node-type chips — 16x16
# --------------------------------------------------------------------------
def wdot(cx, cy, r=1.1) -> str:
    return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="#FFFFFF" stroke="none"/>'


QUOTE = "M4.5 4.5h2.6v2.6L5.9 10H4.8l.9-2.9H4.5z"
NODE: dict[str, tuple[str, str, str]] = {
    # name: (colour, glyph, label for preview)
    "sequence": (P["steel"], wdot(4.4, 5) + wdot(4.4, 8) + wdot(4.4, 11) + white("M6.8 5h5 M6.8 8h5 M6.8 11h5"), "SEQUENCE"),
    "set": (P["steel"], wdot(5.5, 5.5, 1.4) + wdot(10.5, 5.5, 1.4) + wdot(5.5, 10.5, 1.4) + wdot(10.5, 10.5, 1.4), "SET"),
    "encapsulated": (P["steel"], '<rect x="3.5" y="3.5" width="9" height="9" rx="1.8" stroke="#FFFFFF" stroke-width="1.3"/>'
                     + '<rect x="6.3" y="6.3" width="3.4" height="3.4" rx=".7" fill="#FFFFFF" stroke="none"/>', "Encapsulated"),
    "context": (P["bluing"], white("M5.5 4H4v8h1.5 M10.5 4H12v8h-1.5") + wdot(8, 8, 1.1), "[n] context"),
    "application": (P["bluing"], white("M5.8 4 3.8 8l2 4 M10.2 4l2 4-2 4") + wdot(8, 8, 1.1), "[APPLICATION n]"),
    "private": (P["bluing"], white("M6 4c-1.4 0-1.4 1-1.4 2S4.2 8 3.6 8c.6 0 1 .6 1 2s0 2 1.4 2 M10 4c1.4 0 1.4 1 1.4 2s.4 2 1 2c-.6 0-1 .6-1 2s0 2-1.4 2") + wdot(8, 8, 1.1), "[PRIVATE n]"),
    "integer": (P["rust"], white("M6.6 3.8 5.6 12.2 M10.6 3.8l-1 8.4 M3.8 6.4h8.6 M3.6 9.6h8.6"), "INTEGER"),
    "enumerated": (P["rust"], '<circle cx="8" cy="8" r="4.4" stroke="#FFFFFF" stroke-width="1.3"/>' + wdot(8, 8, 1.8), "ENUMERATED"),
    "boolean": (P["rust"], '<rect x="3" y="5" width="10" height="6" rx="3" stroke="#FFFFFF" stroke-width="1.3"/>' + wdot(10, 8, 1.6), "BOOLEAN"),
    "real": (P["rust"], white("M3.5 9.2c1.5-3 3-3 4.5 0s3 3 4.5 0"), "REAL"),
    "oid": (P["teal"], white("M3.6 8h8.8", 1.2) + wdot(3.6, 8, 1.5) + wdot(8, 8, 1.5) + wdot(12.4, 8, 1.5), "OBJECT IDENTIFIER"),
    "string": (P["verdigris"], f'<path d="{QUOTE}" fill="#FFFFFF" stroke="none"/>'
               f'<path d="{QUOTE}" transform="translate(4.2 0)" fill="#FFFFFF" stroke="none"/>' + white("M4.5 12h7"), "UTF8/Printable/IA5…"),
    "time": (P["brass"], '<circle cx="8" cy="8" r="4.8" stroke="#FFFFFF" stroke-width="1.3"/>' + white("M8 5.4V8l1.8 1.2", 1.3), "UTCTime/GeneralizedTime"),
    "bit-string": (P["slate"], white("M4 4v8 M6.7 8.5V12 M9.3 4v8 M12 4v8", 1.5), "BIT STRING"),
    "octet-string": (P["slate"], '<rect x="3" y="5" width="4.6" height="6" rx="1" stroke="#FFFFFF" stroke-width="1.3"/>'
                     '<rect x="8.4" y="5" width="4.6" height="6" rx="1" stroke="#FFFFFF" stroke-width="1.3"/>', "OCTET STRING"),
    "null": (P["pewter"], '<circle cx="8" cy="8" r="4.2" stroke="#FFFFFF" stroke-width="1.3"/>' + white("M4.8 11.2l6.4-6.4", 1.3), "NULL"),
    "unknown": (P["pewter"], white("M6.1 6.1a2 2 0 1 1 3 1.7c-.7.4-1.1.9-1.1 1.6v.3") + wdot(8, 12, 0.95), "Unknown tag"),
    "malformed": (P["crimson"], white("M8 4v5.2", 1.6) + wdot(8, 11.8, 1.05), "Malformed"),
}


def node_svg(colour: str, glyph: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" '
        'fill="none" stroke-linecap="round" stroke-linejoin="round">'
        f'<rect width="16" height="16" rx="4" fill="{colour}"/>{glyph}</svg>'
    )


# --------------------------------------------------------------------------
# Status badges — 16x16 discs
# --------------------------------------------------------------------------
STATUS: dict[str, tuple[str, str]] = {
    "valid": (P["verdigris"], white("M4.8 8.2l2.2 2.2 4.2-4.4", 1.6)),
    "invalid": (P["crimson"], white("M5.5 5.5l5 5 M10.5 5.5l-5 5", 1.6)),
    "revoked": (P["crimson"], '<circle cx="8" cy="8" r="3.8" stroke="#FFFFFF" stroke-width="1.4"/>' + white("M5.3 10.7l5.4-5.4", 1.4)),
    "expired": (P["brass"], '<circle cx="8" cy="8" r="4" stroke="#FFFFFF" stroke-width="1.3"/>' + white("M8 5.8V8l1.6 1", 1.3)),
    "not-yet-valid": (P["steel"], white("M5.5 4.2h5 M5.5 11.8h5 M6 4.2c0 2.6 4 2.4 4 3.8s-4 1.2-4 3.8 M10 4.2c0 2.6-4 2.4-4 3.8s4 1.2 4 3.8", 1.2)),
    "untrusted": (P["brass"], white("M8 3.8l3.4 1.4v2.6c0 2.2-1.4 3.6-3.4 4.4-2-.8-3.4-2.2-3.4-4.4V5.2z", 1.2) + white("M8 6.2v2", 1.3) + wdot(8, 10, 0.75)),
    "trusted": (P["verdigris"], white("M8 3.8l3.4 1.4v2.6c0 2.2-1.4 3.6-3.4 4.4-2-.8-3.4-2.2-3.4-4.4V5.2z", 1.2) + white("M6.5 8l1.1 1.1 2-2.1", 1.2)),
    "warning": (P["brass"], white("M8 4.3v4.6", 1.7) + wdot(8, 11.4, 1.05)),
    "unsupported": (P["pewter"], white("M6.1 6.1a2 2 0 1 1 3 1.7c-.7.4-1.1.9-1.1 1.6v.3", 1.5) + wdot(8, 12, 0.95)),
    "info": (P["steel"], white("M8 7.4v4.2", 1.7) + wdot(8, 4.9, 1.05)),
    "pending": (P["pewter"], wdot(4.8, 8, 1.1) + wdot(8, 8, 1.1) + wdot(11.2, 8, 1.1)),
}


def status_svg(colour: str, glyph: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" '
        'fill="none" stroke-linecap="round" stroke-linejoin="round">'
        f'<circle cx="8" cy="8" r="8" fill="{colour}"/>{glyph}</svg>'
    )


# --------------------------------------------------------------------------
# Brand: app icon, small app icon, logo mark
# --------------------------------------------------------------------------
def starburst(cx, cy, r_out, r_in, points) -> str:
    pts = []
    for i in range(points * 2):
        a = math.pi * i / points - math.pi / 2
        r = r_out if i % 2 == 0 else r_in
        pts.append(f"{cx + r * math.cos(a):.1f},{cy + r * math.sin(a):.1f}")
    return "M" + " L".join(pts) + "Z"


def tlv_row(x, y, h, t, l, v, gap, rx, colours=(ICON_TAG, ICON_LEN, ICON_VAL)) -> str:
    out = []
    for w, c in zip((t, l, v), colours):
        out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{c}"/>')
        x += w + gap
    return "".join(out)


def mark_body(detail: str, guide: str, cutout: str) -> str:
    """Tree of TLV rows plus a certificate seal, on a 1024 canvas."""
    if detail == "full":
        h, g, rx, sw = 64, 14, 15, 12
        rows = [(208, 226, 88, 88, 412), (304, 338, 72, 72, 300), (304, 450, 72, 72, 188), (400, 562, 64, 64, 120)]
        lines = (f'<path d="M252 290V482H292 M252 370H292 M340 514V594H388" stroke="{guide}" '
                 f'stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
        sx, sy, so, si = 704, 690, 124, 108
    else:  # bold variant for 16–48 px
        h, g, rx, sw = 104, 22, 24, 20
        rows = [(200, 236, 130, 130, 360), (350, 412, 120, 120, 140)]
        lines = (f'<path d="M265 340V464H342" stroke="{guide}" stroke-width="{sw}" '
                 f'stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
        sx, sy, so, si = 650, 650, 132, 113
    bars = "".join(tlv_row(x, y, h, t, l, v, g, rx) for x, y, t, l, v in rows)
    burst = starburst(sx, sy, so, si, 22)
    ribbons = (
        f'<path d="M{sx-70} {sy+so*0.72} L{sx-104} {sy+so+92} L{sx-62} {sy+so+66} L{sx-30} {sy+so+104} L{sx-8} {sy+so*0.92}Z" fill="#9C3A1B"/>'
        f'<path d="M{sx+70} {sy+so*0.72} L{sx+104} {sy+so+92} L{sx+62} {sy+so+66} L{sx+30} {sy+so+104} L{sx+8} {sy+so*0.92}Z" fill="#9C3A1B"/>'
    )
    k = so / 124
    check = (f'<path d="M{sx-46*k:.0f} {sy+2*k:.0f} L{sx-12*k:.0f} {sy+36*k:.0f} L{sx+50*k:.0f} {sy-30*k:.0f}" '
             f'stroke="#FFFFFF" stroke-width="{26*k:.0f}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>')
    seal_svg = (
        ribbons
        + (f'<path d="{burst}" fill="none" stroke="{cutout}" stroke-width="{28*k:.0f}" stroke-linejoin="round"/>' if cutout else "")
        + f'<path d="{burst}" fill="url(#sealGrad)"/>'
        + f'<circle cx="{sx}" cy="{sy}" r="{si*0.74:.0f}" fill="none" stroke="#FFFFFF" stroke-opacity=".35" stroke-width="{6*k:.0f}"/>'
        + check
    )
    return lines + bars + seal_svg


SEAL_GRAD = ('<linearGradient id="sealGrad" x1="0" y1="0" x2="0" y2="1">'
             f'<stop offset="0" stop-color="{P["rust_hi"]}"/><stop offset="1" stop-color="{P["rust_lo"]}"/></linearGradient>')


def app_icon(detail: str) -> str:
    # The small variant fills the whole square (16-48 px), the full one keeps macOS margins.
    tile = ('x="100" y="100" width="824" height="824" rx="185"', 'x="101.5" y="101.5" width="821" height="821" rx="183.5"', "")
    if detail == "bold":
        tile = ('x="0" y="0" width="1024" height="1024" rx="200"', 'x="2" y="2" width="1020" height="1020" rx="198"',
                ' transform="translate(512 512) scale(1.2) translate(-500 -560)"')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
<defs>
<linearGradient id="tile" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2E3647"/><stop offset="1" stop-color="#151920"/></linearGradient>
<linearGradient id="sheen" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#FFFFFF" stop-opacity=".10"/><stop offset=".5" stop-color="#FFFFFF" stop-opacity="0"/></linearGradient>
{SEAL_GRAD}
</defs>
<rect {tile[0]} fill="url(#tile)"/>
<rect {tile[0]} fill="url(#sheen)"/>
<rect {tile[1]} fill="none" stroke="#FFFFFF" stroke-opacity=".08" stroke-width="3"/>
<g{tile[2]}>{mark_body(detail, "#59647A", "#1C212B")}</g>
</svg>"""


def logo_mark() -> str:
    # Transparent background; tree guides follow the text colour.
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="160 160 760 760">
<defs>{SEAL_GRAD}</defs>
<g color="#59647A">{mark_body("bold", "currentColor", "")}</g>
</svg>"""


# --------------------------------------------------------------------------
# Illustrations — 240x160, outlines in currentColor, accents from palette
# --------------------------------------------------------------------------
def mini_cert(x, y, accent, w=58, h=40, glyph="") -> str:
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="5" fill="currentColor" fill-opacity=".06" stroke="currentColor" stroke-opacity=".55" stroke-width="2"/>'
        f'<path d="M{x+9} {y+12}h{w-26} M{x+9} {y+21}h{w-36}" stroke="currentColor" stroke-opacity=".4" stroke-width="2.4" stroke-linecap="round"/>'
        f'<circle cx="{x+w-12}" cy="{y+h-10}" r="9" fill="{accent}"/>{glyph}'
    )


def badge_check(cx, cy) -> str:
    return f'<path d="M{cx-4} {cy}l2.8 2.8 5.2-5.4" stroke="#fff" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'


def badge_x(cx, cy) -> str:
    return f'<path d="M{cx-3.5} {cy-3.5}l7 7 M{cx+3.5} {cy-3.5}l-7 7" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/>'


def illo(body: str, w=240, h=160) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" fill="none">'
            f"{body}</svg>")


def tlv_small(x, y, t, l, v, h=9, op=1.0) -> str:
    return tlv_row(x, y, h, t, l, v, 3, 2.5, (P["rust"], P["steel"], P["verdigris"])).replace("/>", f' fill-opacity="{op}"/>')


def chain3(accents, glyphs, broken=False) -> str:
    xs = [14, 91, 168]
    out = []
    for i in range(2):
        x1, x2 = xs[i] + 58, xs[i + 1]
        if broken and i == 1:
            out.append(f'<path d="M{x1} 80h5 l3 -5 l3 10 l3 -5" stroke="{P["crimson"]}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>')
            out.append(f'<path d="M{x2-6} 80h6" stroke="currentColor" stroke-opacity=".5" stroke-width="2.2" stroke-linecap="round"/>')
        else:
            out.append(f'<path d="M{x1} 80H{x2}" stroke="currentColor" stroke-opacity=".5" stroke-width="2.2" stroke-dasharray="1 5" stroke-linecap="round"/>')
    for x, a, g in zip(xs, accents, glyphs):
        out.append(mini_cert(x, 60, a, glyph=g(x + 46, 90) if g else ""))
    return "".join(out)


ILLUSTRATIONS: dict[str, str] = {
    "empty-workbench": illo(
        '<rect x="34" y="14" width="172" height="132" rx="14" stroke="currentColor" stroke-opacity=".35" stroke-width="2" stroke-dasharray="6 6"/>'
        '<path d="M98 40h32l14 14v58a5 5 0 0 1-5 5H98a5 5 0 0 1-5-5V45a5 5 0 0 1 5-5z" fill="currentColor" fill-opacity=".06" stroke="currentColor" stroke-opacity=".6" stroke-width="2"/>'
        '<path d="M130 40v14h14" stroke="currentColor" stroke-opacity=".6" stroke-width="2" stroke-linejoin="round"/>'
        + tlv_small(101, 64, 8, 8, 20) + tlv_small(109, 78, 8, 8, 14) + tlv_small(109, 92, 8, 8, 9)
        + f'<path d="M119 0" /><circle cx="160" cy="112" r="14" fill="{P["rust"]}"/>'
        '<path d="M160 104v15 M154.5 113.5 160 119l5.5-5.5" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "empty-workspace": illo(
        '<path d="M40 52a6 6 0 0 1 6-6h40l10 10h98a6 6 0 0 1 6 6v68a6 6 0 0 1-6 6H46a6 6 0 0 1-6-6z" fill="currentColor" fill-opacity=".05" stroke="currentColor" stroke-opacity=".55" stroke-width="2"/>'
        + f'<g transform="rotate(-8 92 74)">{mini_cert(64, 40, P["rust"])}</g>'
        + f'<g transform="rotate(6 150 74)">{mini_cert(122, 34, P["verdigris"])}</g>'
        + '<path d="M40 82h180" stroke="currentColor" stroke-opacity=".55" stroke-width="2"/>'
        + '<path d="M40 82v48a6 6 0 0 0 6 6h168a6 6 0 0 0 6-6V82" fill="currentColor" fill-opacity=".08"/>'
    ),
    "validate-ready": illo(chain3([P["pewter"]] * 3, [None, None, None])
        + f'<path d="M120 14l22 9v14c0 13-9 23-22 28-13-5-22-15-22-28V23z" fill="{P["steel"]}"/>'
        + '<path d="M111 39l6 6 12-12" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'),
    "validate-pass": illo(chain3([P["verdigris"]] * 3, [badge_check] * 3)
        + f'<circle cx="120" cy="32" r="18" fill="{P["verdigris"]}"/>' + '<path d="M111 32l6 6 12-12" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'),
    "validate-fail": illo(chain3([P["verdigris"], P["verdigris"], P["crimson"]], [badge_check, badge_check, badge_x], broken=True)
        + f'<circle cx="120" cy="32" r="18" fill="{P["crimson"]}"/>' + '<path d="M113 25l14 14 M127 25l-14 14" stroke="#fff" stroke-width="3" stroke-linecap="round"/>'),
    "no-results": illo(
        ''.join(f'<rect x="{x}" y="{y}" width="{w}" height="10" rx="3" stroke="currentColor" stroke-opacity=".35" stroke-width="1.6" stroke-dasharray="3 3"/>'
                for x, y, w in [(46, 40, 120), (62, 60, 96), (62, 80, 70), (78, 100, 56)])
        + '<circle cx="150" cy="86" r="26" fill="currentColor" fill-opacity=".04" stroke="currentColor" stroke-opacity=".7" stroke-width="3"/>'
        + f'<path d="M169 105l20 20" stroke="{P["rust"]}" stroke-width="7" stroke-linecap="round"/>'
    ),
    "welcome": illo(
        f'<defs>{SEAL_GRAD}</defs>'
        '<g transform="translate(80 0) scale(.16)">' + mark_body("full", "#8A93A3", "") + '</g>'
        , 320, 160),
}


# --------------------------------------------------------------------------
# Preview sheets
# --------------------------------------------------------------------------
def inner(svg: str) -> str:
    """Embed a whole SVG (keeping its root fill/stroke attributes) in a sheet."""
    return svg


def preview(theme: str) -> str:
    bg, fg, sub = (P["steel_paper"], P["iron"], "#5E6B80") if theme == "light" else (P["iron"], P["frost"], "#8A93A3")
    font = 'font-family="Inter, Helvetica Neue, Arial, sans-serif"'
    W = 1240
    parts = []
    y = 48
    parts.append(f'<text x="40" y="{y}" font-size="26" font-weight="600" fill="{fg}" {font}>Rusty ASN.1 — icons &amp; images ({theme})</text>')
    y += 36

    def heading(t):
        nonlocal y
        y += 22
        parts.append(f'<text x="40" y="{y}" font-size="15" font-weight="600" fill="{sub}" {font}>{t.replace("&", "&amp;")}</text>')
        y += 16

    # brand
    heading("App icon · small-size variant · logo mark")
    parts.append(f'<g transform="translate(40 {y}) scale(.25)">{inner(app_icon("full"))}</g>')
    for i, s in enumerate((64, 32, 16)):
        parts.append(f'<g transform="translate({330 + i*90} {y + 70 - s/2}) scale({s/1024})">{inner(app_icon("bold"))}</g>')
    parts.append(f'<g transform="translate(610 {y+70-24}) scale({48/760}) translate(-160 -160)" color="{sub}"><defs>{SEAL_GRAD}</defs>{mark_body("bold", "currentColor", "")}</g>')
    y += 270

    cell, per_row = 100, 12
    for group, names in UI_GROUPS:
        heading(f"UI · {group}")
        for i, n in enumerate(names):
            cx, cy = 40 + (i % per_row) * cell, y + (i // per_row) * 78
            parts.append(f'<g transform="translate({cx + 38} {cy}) scale(1)" color="{fg}">{inner(ui_svg(UI[n]))}</g>')
            parts.append(f'<text x="{cx + 50}" y="{cy + 44}" font-size="10" text-anchor="middle" fill="{sub}" {font}>{n}</text>')
        y += ((len(names) - 1) // per_row + 1) * 78

    heading("Entity icons (lists & detail headers), 24 px and 48 px")
    for i, (n, body) in enumerate(ENTITY.items()):
        cx = 40 + i * 106
        parts.append(f'<g transform="translate({cx+12} {y})" color="{fg}">{inner(ui_svg(body))}</g>')
        parts.append(f'<g transform="translate({cx+42} {y-12}) scale(2)" color="{fg}">{inner(ui_svg(body))}</g>')
        parts.append(f'<text x="{cx + 50}" y="{y + 54}" font-size="10" text-anchor="middle" fill="{sub}" {font}>{n}</text>')
    y += 78

    heading("ASN.1 node chips (tree view), 16 px and 32 px")
    for i, (n, (c, g, label)) in enumerate(NODE.items()):
        cx, cy = 40 + (i % 9) * 132, y + (i // 9) * 70
        parts.append(f'<g transform="translate({cx} {cy+8})">{inner(node_svg(c, g))}</g>')
        parts.append(f'<g transform="translate({cx+24} {cy}) scale(2)">{inner(node_svg(c, g))}</g>')
        parts.append(f'<text x="{cx}" y="{cy + 50}" font-size="10" fill="{sub}" {font}>{label}</text>')
    y += 150

    heading("Validation status badges, 16 px and 32 px")
    for i, (n, (c, g)) in enumerate(STATUS.items()):
        cx = 40 + i * 108
        parts.append(f'<g transform="translate({cx} {y+8})">{inner(status_svg(c, g))}</g>')
        parts.append(f'<g transform="translate({cx+24} {y}) scale(2)">{inner(status_svg(c, g))}</g>')
        parts.append(f'<text x="{cx}" y="{y + 50}" font-size="10" fill="{sub}" {font}>{n}</text>')
    y += 72

    heading("Illustrations (empty states & validation)")
    for i, (n, svg) in enumerate(ILLUSTRATIONS.items()):
        wide = n == "welcome"
        cx, cy = 40 + (i % 4) * 296, y + (i // 4) * 200
        parts.append(f'<rect x="{cx}" y="{cy}" width="{320 if wide else 240}" height="160" rx="12" fill="{fg}" fill-opacity=".03" stroke="{sub}" stroke-opacity=".25"/>')
        parts.append(f'<g transform="translate({cx} {cy})" color="{fg}">{inner(svg)}</g>')
        parts.append(f'<text x="{cx}" y="{cy + 178}" font-size="10" fill="{sub}" {font}>{n}</text>')
    y += 2 * 200 + 10

    heading("TLV colours (hex view) and palette")
    sw = [("tag · rust", P["rust"]), ("length · steel", P["steel"]), ("value · verdigris", P["verdigris"]), ("brass", P["brass"]),
          ("bluing", P["bluing"]), ("teal", P["teal"]), ("slate", P["slate"]), ("pewter", P["pewter"]), ("crimson", P["crimson"]), ("iron", P["iron"])]
    for i, (n, c) in enumerate(sw):
        cx = 40 + i * 116
        parts.append(f'<rect x="{cx}" y="{y}" width="100" height="40" rx="8" fill="{c}" stroke="{sub}" stroke-opacity=".3"/>')
        parts.append(f'<text x="{cx}" y="{y + 56}" font-size="10" fill="{sub}" {font}>{n} {c}</text>')
    y += 80

    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{y}" viewBox="0 0 {W} {y}">'
            f'<rect width="{W}" height="{y}" fill="{bg}"/>' + "".join(parts) + "</svg>")


# --------------------------------------------------------------------------
# Raster outputs (PNG, .icns, .ico) via resvg
# --------------------------------------------------------------------------
def render(svg: Path, png: Path, size: int | None = None, zoom: float | None = None) -> None:
    cmd = ["resvg", str(svg), str(png)]
    if size:
        cmd[1:1] = ["-w", str(size), "-h", str(size)]
    if zoom:
        cmd[1:1] = ["-z", str(zoom)]
    subprocess.run(cmd, check=True)


def pack_ico(pngs: list[Path], out: Path) -> None:
    datas = [p.read_bytes() for p in pngs]
    header = struct.pack("<HHH", 0, 1, len(datas))
    offset = 6 + 16 * len(datas)
    entries, blobs = b"", b""
    for path, data in zip(pngs, datas):
        w, h = struct.unpack(">II", data[16:24])
        entries += struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    out.write_bytes(header + entries + blobs)


def raster() -> None:
    if not shutil.which("resvg"):
        sys.exit("resvg not found: cargo install resvg")
    brand = ASSETS / "brand"
    gen = brand / "generated"
    gen.mkdir(parents=True, exist_ok=True)
    full, bold = brand / "app-icon.svg", brand / "app-icon-small.svg"
    for s in (16, 32, 48, 64, 128, 256, 512, 1024):
        render(bold if s <= 48 else full, gen / f"app-icon-{s}.png", s)
    # macOS .icns
    iconset = gen / "AppIcon.iconset"
    iconset.mkdir(exist_ok=True)
    for s in (16, 32, 128, 256, 512):
        shutil.copy(gen / f"app-icon-{s}.png", iconset / f"icon_{s}x{s}.png")
        shutil.copy(gen / f"app-icon-{s*2}.png" if (gen / f"app-icon-{s*2}.png").exists() else gen / "app-icon-1024.png",
                    iconset / f"icon_{s}x{s}@2x.png")
    if shutil.which("iconutil"):
        subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(gen / "AppIcon.icns")], check=True)
    shutil.rmtree(iconset)
    # Windows .ico
    pack_ico([gen / f"app-icon-{s}.png" for s in (16, 32, 48, 64, 128, 256)], gen / "app.ico")
    # Preview sheets
    for theme in ("light", "dark"):
        render(ASSETS / "preview" / f"sheet-{theme}.svg", ASSETS / "preview" / f"sheet-{theme}.png", zoom=1)


def main() -> None:
    for n, body in UI.items():
        write(ASSETS / "icons/ui" / f"{n}.svg", ui_svg(body))
    for n, body in ENTITY.items():
        write(ASSETS / "icons/entity" / f"{n}.svg", ui_svg(body))
    for n, (c, g, _) in NODE.items():
        write(ASSETS / "icons/node" / f"{n}.svg", node_svg(c, g))
    for n, (c, g) in STATUS.items():
        write(ASSETS / "icons/status" / f"{n}.svg", status_svg(c, g))
    for n, svg in ILLUSTRATIONS.items():
        write(ASSETS / "illustrations" / f"{n}.svg", svg)
    write(ASSETS / "brand/app-icon.svg", app_icon("full"))
    write(ASSETS / "brand/app-icon-small.svg", app_icon("bold"))
    write(ASSETS / "brand/logo-mark.svg", logo_mark())
    for theme in ("light", "dark"):
        write(ASSETS / "preview" / f"sheet-{theme}.svg", preview(theme))
    grouped = sum(len(v) for _, v in UI_GROUPS)
    assert grouped == len(UI), f"UI_GROUPS lists {grouped} of {len(UI)} icons"
    print(f"ui={len(UI)} entity={len(ENTITY)} node={len(NODE)} status={len(STATUS)} illustrations={len(ILLUSTRATIONS)}")
    if "--raster" in sys.argv:
        raster()


if __name__ == "__main__":
    main()
