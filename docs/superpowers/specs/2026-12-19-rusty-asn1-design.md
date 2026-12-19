# Rusty ASN.1: design

Date: 2026-12-19
Status: approved by user 2026-12-19

## Intent

One modern, cross-platform Rust desktop app that combines the reference projects in `ref/`:

- **ASN1Viewer** (Apache-2.0, C#): fast DER/PEM/hex viewer, tree and colour-coded byte view, leaf editing, nested-ASN.1 parsing, ASN.1 schema modules that label fields.
- **Asn1Editor.WPF** (MIT, C#): full node editor (add/edit/delete/cut/copy/paste), typed value editors, OID dictionary editor, text dumps, binary converter, node hashes, multi-document tabs, session recovery.
- **XCA** (BSD, C++/Qt/OpenSSL): certificate and key management. It covers keys, certificate requests, certificates, CA signing, revocation lists, templates, import/export and chain views.

The user wants all of the useful features from these, in one app, with a modern and user-friendly Rust GUI.

## Goals

1. View, inspect and manipulate any ASN.1 (BER/DER) data.
2. Manage certificates, keys, requests, CRLs and templates the way XCA does, minus the explicitly excluded parts.
3. View certificate chains as a tree.
4. Validate certificates and chains, and explain *why* something fails.
5. A modern, user-friendly GUI: light/dark themes, sidebar navigation, drag-and-drop, keyboard shortcuts.

## Non-goals (user decisions)

- **No smartcard / PKCS#11 support.**
- **No encrypted database**, and no remote SQL database (XCA's MySQL/Postgres). Storage is a plain workspace folder (see Storage).

## Non-goals (builder's calls, can be revisited)

- No UI translations: English only. ASN1Viewer ships Chinese, but that is not required.
- No auto-update.
- No obsolete Netscape extensions in the certificate editor. They are still *displayed* if present.
- No DH-parameter generation (XCA has it, but it is rarely useful).

## Anti-goals (would make it a failure even if it "works")

- **Reporting a certificate as valid when it is not.** The path validator is hand-written (no OpenSSL), so it must fail closed: any unknown critical extension, unsupported algorithm or parse error is a failure, never a pass. It is checked against the NIST PKITS test suite and cross-checked against the `openssl verify` CLI in tests (a test-time tool only, not a dependency).
- **Silently changing bytes.** Opening and saving unchanged data must give back the same bytes, and the hex view must show the real encoding.
- **Losing private keys.** Never delete a key without confirmation, and never overwrite key files without confirmation.
- A cluttered, dialog-heavy UI. Prefer inline panels over modal dialogs where reasonable.

## Constraints

- Language: Rust (stable, edition 2021+). Toolchain present: cargo 1.100.
- Primary platform: macOS (Apple Silicon). Must also build on Windows and Linux.
- Single executable. **No OpenSSL, no C crypto libraries (user decision).** All cryptography comes from pure-Rust crates (RustCrypto). No `ring` or `aws-lc-rs` either, because they contain C/assembly.
- Files up to 16 MiB must stay responsive (ASN1Viewer's limit). Larger files are rejected with a clear message.
- Licences: reuse data files (OID lists, ASN.1 modules, XCA templates) with attribution in an About/licences screen. Do not copy code verbatim. Re-implement instead.

## Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| egui/eframe + OpenSSL (vendored) | Matches XCA feature-for-feature, with tested chain verification. Cost: C dependency. | Rejected by user |
| **egui + pure-Rust crypto (RustCrypto)** | 100% Rust, no C toolchain. Costs: path validation must be hand-written (mitigated by PKITS + `openssl verify` cross-check tests); a few algorithms are verify/display-only (see Keys). | **Chosen by user** |
| Tauri (HTML/CSS UI) + OpenSSL | Most polished look, but the UI is a web page, not a Rust GUI as requested. | Rejected |

The **ASN.1 parser/encoder is custom** in all cases. Existing crates (`der`, `asn1-rs`) don't keep per-node byte offsets and header lengths, don't tolerate malformed or BER input for viewing, and don't support structural editing.

## Architecture

A Cargo workspace with three crates:

```
rusty-asn1/
  crates/
    asn1-core/     # pure Rust, no GUI, no OpenSSL. Parser, tree model, encoder, editing ops,
                   # value decoding, OID registry, schema modules, text dumps, converters
    pki-core/      # RustCrypto-backed: keys, CSRs, certs, CRLs, templates, workspace store,
                   # chain building, RFC 5280 path validation, import/export
  app/             # eframe/egui GUI binary "rusty-asn1"
  assets/          # OID list, ASN.1 modules, built-in templates, fonts, icons
```

`asn1-core` and `pki-core` have no GUI dependency, and `cargo tree` must show no `openssl-sys`, `ring` or `aws-lc-sys`. Add a CI/test check for this. They are unit-tested on their own. The GUI only calls into them.

### Key crates

- GUI: `eframe`/`egui`, `egui_extras` (tables), `rfd` (native file dialogs), `serde`/`serde_json`, `directories` (config paths).
- Encoding: `der`, `x509-cert` (with `builder` feature for certs/CSRs), `x509-ocsp`, `cms` (PKCS#7/CMS), `pkcs8` (with `encryption`: PBES2, PBKDF2, scrypt), `pkcs1`, `sec1`, `spki`, `pem-rfc7468`, `base64ct`, `const-oid` (OID names). For PKCS#12, use `p12-keystore` (pure Rust, read and write), or RustCrypto `pkcs12` if it covers read+write by build time.
- Algorithms: `rsa` (PKCS#1 v1.5 + PSS), `p256`, `p384`, `p521`, `k256`, `ecdsa`, `ed25519-dalek`, `dsa` (verify only), `sha1`, `sha2`, `md-5`, `signature`, `rand_core`/`getrandom`.
- OS trust roots: `rustls-native-certs` (reads the OS store via platform APIs; no OpenSSL).
- Network (optional, user-triggered): `ureq` **without TLS**. CRL, OCSP and AIA URLs are almost always `http://`. `https://` URLs are reported as unsupported rather than pulling in a C TLS stack. Bundle Inter (UI) and JetBrains Mono (hex/dumps) fonts, both OFL.

## Feature set

### A. ASN.1 workbench (from ASN1Viewer + Asn1Editor)

**Input**
- Open by menu, drag-and-drop, recent files and command-line argument.
- Auto-detect DER/BER binary, PEM (any label, multiple blocks), Base64 and hex (with whitespace, colons and `0x`).
- "Input Text" panel: paste text and the tree re-parses live as you type (debounced).
- Bundled sample files (cert, key, CSR, CRL, PFX, P7B, CMS) under a "Samples" menu.

**Tree view**
- One row per node: icon by type, tag name (universal/application/context/private + number), length, decoded value preview, OID friendly name.
- Toggles (from Asn1Editor): show offset, length, tag number, node path, hex vs decoded content, integers as decimal or hex, ISO-8601 dates.
- Expand/collapse all or a subtree, and search across tags, values and OIDs.
- Nested ASN.1: OCTET STRING / BIT STRING contents that parse as valid DER are offered as children, automatically and via "Parse as ASN.1".
- Schema labels (from ASN1Viewer): when a structure matches a bundled module type (Certificate, TBSCertificate, CertificationRequest, CRL, PKCS#8, PKCS#12 PFX, ContentInfo/SignedData, ECPrivateKey, RSAPrivateKey, …), nodes show field names such as `tbsCertificate.serialNumber`. A "Modules" browser lists the bundled module definitions.

**Hex view**
- Offset | hex | ASCII columns, groups of 8, virtualised scrolling.
- The selected node's tag bytes are shown in red, length in blue, value in green. Clicking a byte selects the node that owns it.
- Status bar shows offset, header length, content length and depth.

**Editing (from Asn1Editor)**
- Edit node value with a typed editor: INTEGER (dec/hex), BOOLEAN, OID (with name lookup), BIT STRING (unused-bits + hex), UTCTime/GeneralizedTime (date picker), the string types, NULL, and a raw hex editor for anything.
- Add node (as last child / before / after) with tag picker and value, delete, cut, copy, paste (before/after/child).
- Parent length fields are re-encoded automatically after every change.
- Undo/redo for all edits.
- Save, Save As, save selected node as file, and "save binary copy" in DER, PEM (choose label) or hex.

**Tools**
- Text dump in OpenSSL `asn1parse` style and certutil style, plus copy and save.
- Binary converter: text ↔ hex ↔ Base64 ↔ PEM ↔ binary, with encoding choice for text.
- Node hashes: MD5, SHA-1, SHA-256, SHA-384 and SHA-512 of the selected node's full encoding and of its value.
- OID dictionary: bundled list (dumpasn1-derived, from ASN1Viewer's `oids.txt` plus XCA's `oids.text`) plus user-defined entries. The user list is editable and searchable, and saved in the config dir.
- Compare two documents (from Asn1Editor's "Compare with…"): side-by-side trees with differing nodes highlighted.

**Documents**
- Multiple documents in tabs, with an unsaved-changes indicator.
- Session recovery: open tabs, including unsaved buffers, are restored after restart or crash.

### B. Certificate manager (from XCA, minus smartcards and encrypted DB)

**Storage: workspace folder (builder's call).**
- A workspace is a normal folder: `keys/`, `certs/`, `requests/`, `crls/`, `templates/` holding PEM files, plus `workspace.json` for metadata. Metadata covers internal names, comments, which key belongs to which cert, CA serial counters, revocation entries per CA and trust flags.
- Readable by OpenSSL and other tools, and works well with git.
- Private keys are stored as unencrypted PEM with file permissions 0600, as the user chose no encryption. The UI shows a one-time notice explaining this.
- Several workspaces can be opened, one at a time. Recent workspaces are listed.

**Keys**
- Generate and sign with: RSA (2048/3072/4096), EC (P-256, P-384, P-521, secp256k1), Ed25519.
- Verify and display only (no generation/signing): DSA, and brainpool / Ed448 where a maintained pure-Rust crate exists at build time. Otherwise these are display-only, and signature checks report "unsupported algorithm", which counts as a failure, never a pass.
- Import PEM/DER/PKCS#8 (encrypted ones prompt for a password), export PEM/DER/PKCS#8, encrypted PKCS#8 on export, and public key export.
- Details: type, size/curve, fingerprint, and which certs/requests use it.

**Certificate requests (CSR)**
- Create from key + subject DN + extensions (+ template), import/export, view, and sign (becomes a cert).

**Certificates**
- Create self-signed, or signed by a CA in the workspace, from a CSR or from scratch.
- Fields: subject DN (all common attributes), validity (days/months/years, "midnight" option, no-well-defined-expiry), serial, signature hash. Extensions: basic constraints (CA flag + path length, critical), key usage, extended key usage, SAN (DNS/IP/URI/email/RID), SKI/AKI, CRL distribution points, AIA (OCSP/caIssuers), certificate policies, name constraints.
- Templates: built-in CA, TLS server and TLS client (adapted from XCA's `misc/*.xca`) plus user templates. "Apply subject", "apply extensions" and "apply all" behave as in XCA.
- Import PEM/DER/PKCS#7/PKCS#12 (all items imported, key matched to cert). Export PEM/DER, PEM chain, PKCS#7, and PKCS#12 with password.
- Detail view: summary card (subject, issuer, validity bar, key, fingerprints SHA-1/SHA-256), extensions list, and "Open in ASN.1 workbench" (jumps to tree view).
- Renew (same key, new validity) and revoke (reason + date, records into the CA's revocation list).

**CRLs**
- Generate a CRL for a CA from its revocation entries (next update, CRL number, hash).
- Import/export and view details (entries, reasons, dates).

### C. Chain viewer and validation

- **Chain view:** a tree in the Certificates list showing CA → intermediate → leaf hierarchy (like XCA). A dedicated chain panel for any cert shows the built path as a vertical "card" chain with a status badge on each link.
- **Chain building:** issuer lookup in the workspace, then certificates in the opened file (e.g. a PEM bundle or P7B), then OS trust roots, then (optional, user-triggered) AIA caIssuers download.
- **Validation (own RFC 5280 path validator in `pki-core`):** signature, validity window (with a "validate at date…" option), basic constraints and path length, key usage / EKU for a chosen purpose (TLS server/client, code signing, email, any), name constraints, policy checks, and hostname check for TLS server certs. Revocation via CRLs in the workspace or file, plus optional online CRL/OCSP fetch, all user-triggered with no background network.
- **Trust anchors:** choose OS roots, workspace CAs marked trusted, or a specific file.
- **Result report:** pass/fail per check per certificate in the chain, with each failure explained in plain language (e.g. "intermediate CA has pathLenConstraint 0 but issues another CA"). Exportable as text.
- **Quick validate:** drop any cert/bundle onto the Validate screen without importing it into a workspace.

## GUI layout

Sidebar navigation, with content changing to the right. Light/dark theme following the OS, with a manual override. A command palette (⌘K / Ctrl+K) gives access to every action.

```
┌──────────┬──────────────────────────────────────────────────────────────┐
│ ◆ Rusty  │ [cert.pem ×] [req.csr ×] [+]                  🔍 ⌘K   ☀/☾   │
│  ASN.1   ├────────────────────────┬─────────────────────────────────────┤
│          │ ▾ SEQUENCE  (1342)     │ Node: tbsCertificate.validity       │
│ ▣ Work-  │   ▾ SEQUENCE tbsCert…  │ Tag 0x30  Len 30  Offset 0x00A3     │
│   bench  │     ▸ [0] version      │ ┌ Value editor ─────────────────┐   │
│ 🔑 Keys  │       INTEGER serial … │ │ notBefore  2026-01-01 00:00Z  │   │
│ 📄 Certs │     ▸ SEQUENCE sigAlg  │ └───────────────────────────────┘   │
│ ✉ Reqs   │     ▾ SEQUENCE valid…  ├─────────────────────────────────────┤
│ ⛔ CRLs  │         UTCTime 2601…  │ 000000A0  30 82 05 3A [30 1E] 17 0D │
│ ▤ Tem-   │         UTCTime 2701…  │ 000000B0  32 36 30 31 30 31 30 30 … │
│   plates │     ▸ SEQUENCE subject │  (tag red, length blue, value green)│
│ ✓ Vali-  │                        │                                     │
│   date   │                        │                                     │
│ ⚙ Tools  │                        │                                     │
├──────────┴────────────────────────┴─────────────────────────────────────┤
│ offset 0xA3 · header 2 · content 30 · depth 3 · DER · 1342 bytes        │
└─────────────────────────────────────────────────────────────────────────┘
```

Workspace screens (Keys/Certs/Requests/CRLs/Templates) use a sortable, filterable table on the left and a detail panel on the right. "New…" actions open a side panel or wizard rather than modal stacks. Destructive actions confirm, and show an undo toast where possible.

## Icons and imagery

Designed and generated. See `assets/README.md` and the preview sheets `assets/preview/sheet-{light,dark}.png`. Source: `tools/gen_assets.py`.

- Palette "Patina": rust / steel / verdigris = tag / length / value (shared by the hex view and the brand), plus brass, bluing, teal, slate, pewter, crimson and iron.
- App icon (macOS `.icns`, Windows `.ico`, PNGs 16–1024, full-bleed small-size variant), logo mark.
- 76 UI icons (24 px, `currentColor`), 11 entity icons, 18 ASN.1 node-type chips, 11 validation status badges, 7 illustrations (empty states, validation pass/fail, welcome).
- The UI typefaces are still the builder's choice (Inter + JetBrains Mono suggested above).

## Settled after review (builder's calls)

- **Validator bar (PKITS):** fail-closed. Every PKITS case that should fail must fail or report "unsupported", and every case covering a supported feature must give the expected result. Supported: signatures, validity, basic constraints/path length, key usage/EKU, name constraints (DNS, email, URI, IP, directory name), certificate policies without mapping, and full CRLs. Reported as "unsupported", which is never a pass: policy mapping, requireExplicitPolicy/inhibitAnyPolicy, delta CRLs, indirect CRLs and partitioned CRL distribution points.
- **Editing encoding:** only the edited node and its ancestors' length headers are re-encoded (in DER). All other bytes, including BER or non-minimal encodings, are kept as they were.
- **Re-signing:** after editing a certificate, CSR or CRL in the workbench, a "Re-sign with workspace key…" action signs the edited TBS with a chosen workspace key. This is an explicit action, never automatic. `asn1-core` stays independent; the action lives in the app layer and calls `pki-core`.
- **Workspace source of truth:** the folder is the source of truth. It is rescanned when the workspace opens and when the window regains focus. New PEM/DER files are picked up automatically, metadata for missing files is dropped with a notice, and key↔cert links are recomputed by public-key match rather than stored.

## Decided by the user

- Rust desktop GUI, cross-platform; include useful features from all three references.
- egui + pure-Rust crypto libraries; no dependency on OpenSSL.
- No smartcard/PKCS#11.
- No encrypted database.
- No import of XCA `.xdb` databases. Migration from XCA is via exported PEM/PKCS#12 files.
- Milestone order:
  1. ASN.1 workbench (viewer + editor + tools).
  2. Certificate viewing, chain view and validation.
  3. Workspace management: key/CSR/cert generation, CA signing, CRLs, templates, import/export.

## Builder's calls (made in this doc, flagged for the user to check)

- Pure-Rust crate selection listed under Key crates; custom ASN.1 parser.
- Brainpool/Ed448/DSA are verify/display-only; `https://` fetches unsupported.
- Workspace = plain folder of PEM files + `workspace.json`. Private keys unencrypted at rest (0600).
- English only; no auto-update; no Netscape extension editing; no DH params.
- Online fetching (OCSP/CRL/AIA) included but only on explicit user action.
- App name "Rusty ASN.1", binary `rusty-asn1`.

## Left to the builder

- Exact widget styling within the icon/palette system above (must meet WCAG AA contrast in both themes).
- Internal module boundaries within the crates.
- How complete the ASN.1 module-notation parser is. It must handle the bundled modules: SEQUENCE/SET/CHOICE/OF, OPTIONAL/DEFAULT, IMPLICIT/EXPLICIT tagging and ANY DEFINED BY for the common PKIX cases. Unknown constructs degrade to unlabelled nodes.
- Test strategy details. At minimum: parser round-trip on all sample files (including ASN1Viewer's test files), edit → re-encode correctness, and validation results checked against the NIST PKITS suite and compared against the `openssl verify` CLI (test-time only) on generated chains (expired, wrong issuer, revoked, pathlen violation, wrong EKU).
- Packaging (a `.app` bundle on macOS is nice-to-have).
