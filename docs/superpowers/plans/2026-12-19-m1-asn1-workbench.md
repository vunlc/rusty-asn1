# Milestone 1: ASN.1 Workbench Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the first usable Rusty ASN.1 build: a cross-platform egui app that opens, views, edits, converts and dumps any ASN.1 (BER/DER) data. It covers everything in spec section "A. ASN.1 workbench".

**Architecture:** A Cargo workspace with a GUI-free, fully tested `asn1-core` library and an `app` binary crate (`rusty-asn1`) built on eframe/egui. The core holds the byte buffer and an arena tree of nodes with absolute offsets. Every edit is a list of byte splices that re-encodes only the edited node and its ancestors' length headers; the tree is then re-parsed. `pki-core` is **not** part of this milestone. It arrives with Milestone 2.

**Tech Stack:** Rust (edition 2024), eframe/egui/egui_extras/egui_kittest 0.38, rfd 0.18, directories 6, serde/serde_json, base64ct 1.8, hex 0.4, md-5/sha1/sha2 0.11, num-bigint 0.4, chrono 0.4, similar 3, thiserror 2.

**Spec:** `docs/superpowers/specs/2026-12-19-rusty-asn1-design.md` (approved). Asset system: `assets/README.md`.

**Later plans:** Milestone 2 (certificate viewing, chains, validation) and Milestone 3 (workspace management) get their own plans after this one ships.

## Global Constraints

- Pure Rust only: `cargo tree` for the workspace must contain none of `openssl-sys`, `openssl`, `ring`, `aws-lc-sys`, `aws-lc-rs`, `native-tls`. A test enforces this (Task 1).
- Files and text inputs are capped at **16 MiB** (`16 * 1024 * 1024` bytes). Larger input is rejected with: `This file is {size:.1} MB. Rusty ASN.1 opens files up to 16 MiB.`
- **Opening and saving unchanged data must give back the same bytes.**
- Edits re-encode only the edited node and its ancestors' length headers, in DER. All other bytes, including BER or non-minimal encodings, stay as they were. Ancestors with indefinite length keep their headers.
- English only. UI copy is in sentence case, written from the user's perspective, and errors say what happened and what to do.
- Every asset is embedded with `include_bytes!`/`include_str!`, so the binary needs no files beside it. Icons follow `assets/README.md`: replace `currentColor` with the theme foreground; node chips and status badges are full colour.
- Fonts: Inter 4.1 (UI) and JetBrains Mono (hex view, dumps), both OFL. Their licence files are shipped and shown on the About screen.
- No code is copied from `ref/`. Data files are reused with attribution: ASN1Viewer (Apache-2.0) for the ASN.1 modules, OID list and sample files; XCA (BSD) for `misc/oids.text`. The OID list derives from Peter Gutmann's dumpasn1.cfg.
- App name "Rusty ASN.1", binary `rusty-asn1`. Config dir: `directories::ProjectDirs::from("dev", "rusty-asn1", "Rusty ASN.1")`.
- Work on branch `m1-asn1-workbench` (the repo has no commits yet). Never commit `ref/`, `target/` or `.DS_Store`.

## Review Focus

1. **Garbage or truncated input** (a JPEG, a cut-off DER file, random bytes). The user should see whatever parsed, with a "malformed" node explaining the problem, and the app must never panic. Pinned by `parse_never_panics_on_any_prefix` (Task 3) and `garbage_input_shows_error_banner` (Task 14).
2. **Large files** (the 1 MB CRL with 164,093 nodes). The tree must open collapsed beyond depth 1 and only lay out visible rows. Pinned by `crl_default_expansion_is_small` (Task 14).
3. **Editing inside encapsulated content**, for example a certificate extension's OCTET STRING-wrapped value. The OCTET STRING, the extension, `extensions`, `tbsCertificate` and `Certificate` lengths must all update. Pinned by `edit_inside_encapsulated_updates_all_ancestors` (Task 6).
4. **A length crossing the short/long-form boundary** (127→128, 255→256) on several ancestors at once. Pinned by `ancestor_length_crosses_long_form_boundaries` (Task 6).
5. **Messy pasted text**: Windows line endings, several PEM blocks, Base64 without a PEM header, hex with colons or `0x` prefixes. Pinned by the `decode_text_*` tests (Task 2).

---

## File Structure

```
Cargo.toml                         workspace (members: crates/asn1-core, app)
.gitignore                         target/, .DS_Store, ref/
NOTICE.md                          third-party data + font attributions
assets/data/oids.txt               merged OID list (generated in Task 1)
assets/asn1-modules/*.txt          15 ASN.1 modules + Known_ASN1_Types.txt (from ASN1Viewer)
assets/samples/*                   19 sample files (from ASN1Viewer TestFiles)
assets/fonts/                      Inter-Regular.ttf, Inter-SemiBold.ttf, JetBrainsMono-Regular.ttf, licences
tools/merge_oids.py                builds assets/data/oids.txt
crates/asn1-core/
  src/lib.rs                       module exports
  src/input.rs                     raw/text → bytes (DER, PEM, Base64, hex), size cap
  src/tag.rs                       Tag, TagClass, NodeFamily, names
  src/tree.rs                      Node, Tree, NodeId, NodePath, navigation
  src/parse.rs                     lenient BER/DER parser, encapsulation rule
  src/oid.rs                       OID encode/decode, OidRegistry
  src/value.rs                     ViewOptions, value previews
  src/search.rs                    node search
  src/encode.rs                    DER length/tag/TLV encoding, typed value encoding
  src/document.rs                  Document, splice edits, undo/redo
  src/dump.rs                      OpenSSL-style and certutil-style dumps
  src/convert.rs                   hex/Base64/PEM/text converter
  src/hash.rs                      MD5/SHA-1/SHA-2 digests
  src/diff.rs                      structural compare
  src/schema/{mod,lexer,ast,parser,matcher}.rs   ASN.1 module notation + labelling
  tests/{fixtures.rs,no_c_deps.rs} + tests/fixtures/{samples.tsv,regressions/*}
app/
  src/main.rs                      args, NativeOptions, run
  src/app.rs                       RustyApp (eframe::App), open/close tabs, screens
  src/theme.rs                     Patina palette, light/dark visuals, TLV tints
  src/fonts.rs                     font installation
  src/icons.rs                     embedded SVG table, currentColor substitution, cache
  src/shell.rs                     sidebar, tab bar, status bar, drag-and-drop, toasts
  src/commands.rs                  command registry, shortcuts, palette filter
  src/state/{settings,session}.rs  settings + recent files, session recovery
  src/workbench/{mod,tab,tree_view,hex_view,details,editors,input_panel}.rs
  src/tools/{dump_view,converter,hashes,oid_editor,modules,compare}.rs
  src/about.rs
  tests/ui.rs                      egui_kittest tests
```

---

### Task 1: Workspace scaffold, data assets, no-C guard

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `NOTICE.md`, `crates/asn1-core/Cargo.toml`, `crates/asn1-core/src/lib.rs`, `app/Cargo.toml`, `app/src/main.rs`, `tools/merge_oids.py`, `assets/data/oids.txt`, `assets/asn1-modules/*`, `assets/samples/*`, `assets/fonts/*`, `crates/asn1-core/tests/no_c_deps.rs`, `crates/asn1-core/tests/fixtures/samples.tsv`, `crates/asn1-core/tests/fixtures/regressions/*`

**Interfaces:**
- Produces: workspace layout; `asn1_core` crate (empty modules declared in `lib.rs`); `rusty-asn1` binary that opens an empty window titled "Rusty ASN.1".

- [ ] **Step 1: Create the branch and ignore file**

```bash
git checkout -b m1-asn1-workbench
printf 'target/\n.DS_Store\nref/\n' > .gitignore
```

- [ ] **Step 2: Write the workspace manifests**

Root `Cargo.toml`: `[workspace] members = ["crates/asn1-core", "app"]`, `resolver = "3"`, and `[workspace.package] edition = "2024"`, `license = "MIT"`. Put shared versions in `[workspace.dependencies]`: `eframe = "0.38"`, `egui = "0.38"`, `egui_extras = { version = "0.38", features = ["svg", "image"] }`, `egui_kittest = { version = "0.38", features = ["wgpu", "snapshot"] }`, `rfd = "0.18"`, `directories = "6"`, `serde = { version = "1", features = ["derive"] }`, `serde_json = "1"`, `base64ct = { version = "1.8", features = ["alloc"] }`, `hex = "0.4"`, `md-5 = "0.11"`, `sha1 = "0.11"`, `sha2 = "0.11"`, `num-bigint = "0.4"`, `chrono = "0.4"`, `similar = "3"`, `thiserror = "2"`.
`crates/asn1-core` depends on base64ct, hex, md-5, sha1, sha2, num-bigint, chrono, similar, thiserror, serde, serde_json. `app` (package `rusty-asn1`, `[[bin]] name = "rusty-asn1"`) depends on `asn1-core` (path), eframe, egui, egui_extras, rfd, directories, serde, serde_json, base64ct, chrono. Its dev-dependencies are egui_kittest and tempfile 3.

- [ ] **Step 3: Copy data files from `ref/`**

```bash
mkdir -p assets/asn1-modules assets/samples assets/fonts assets/data crates/asn1-core/tests/fixtures/regressions
cp ref/ASN1Viewer-main/ASN1Viewer.Core/files/Asn1Modules/*.txt assets/asn1-modules/ && rm assets/asn1-modules/oids.txt
cp ref/ASN1Viewer-main/ASN1Viewer/files/TestFiles/* assets/samples/
cp ref/ASN1Viewer-main/ASN1Viewer.Tests/samples.tsv crates/asn1-core/tests/fixtures/
cp "ref/ASN1Viewer-main/ASN1Viewer/self test files/"*.txt crates/asn1-core/tests/fixtures/regressions/
```

- [ ] **Step 4: Fetch the fonts**

```bash
S=$(mktemp -d) && curl -sL -o $S/inter.zip https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip
unzip -j $S/inter.zip extras/ttf/Inter-Regular.ttf extras/ttf/Inter-SemiBold.ttf -d assets/fonts/
unzip -p $S/inter.zip LICENSE.txt > assets/fonts/Inter-LICENSE.txt
curl -sL -o assets/fonts/JetBrainsMono-Regular.ttf https://github.com/JetBrains/JetBrainsMono/raw/master/fonts/ttf/JetBrainsMono-Regular.ttf
curl -sL -o assets/fonts/JetBrainsMono-OFL.txt https://github.com/JetBrains/JetBrainsMono/raw/master/OFL.txt
```

- [ ] **Step 5: Write `tools/merge_oids.py` and generate `assets/data/oids.txt`**

The output format is one entry per line, `dotted<TAB>name`, sorted by dotted OID, with no comments. Sources, in order:
1. `ref/ASN1Viewer-main/ASN1Viewer.Core/files/Asn1Modules/oids.txt`. Its lines are `dotted name…`: skip blank lines and lines starting with `#`, split on the first space.
2. `ref/xca-main/misc/oids.text`. Its lines are `dotted:<ws>short:<ws>long`: use `short` (without the colon), and only when the OID is not already present.

Run: `python3 tools/merge_oids.py && grep -P '^2\.5\.4\.3\t' assets/data/oids.txt`
Expected: `2.5.4.3	commonName`

- [ ] **Step 6: Write `NOTICE.md`**

List each third-party item with its licence and what was taken: ASN1Viewer (Apache-2.0: ASN.1 modules, sample files, OID list), dumpasn1.cfg by Peter Gutmann (origin of the OID list), XCA (BSD: `misc/oids.text`), Inter (OFL-1.1), JetBrains Mono (OFL-1.1). Asn1Editor.WPF (MIT) is credited as feature inspiration only.

- [ ] **Step 7: Write the failing no-C guard test**

```rust
// crates/asn1-core/tests/no_c_deps.rs
#[test]
fn workspace_has_no_c_crypto_dependencies() {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["tree", "--workspace", "--prefix", "none", "-e", "normal,build"])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output().expect("cargo tree runs");
    let tree = String::from_utf8_lossy(&out.stdout);
    for banned in ["openssl-sys ", "openssl ", "ring ", "aws-lc-sys ", "aws-lc-rs ", "native-tls "] {
        assert!(!tree.lines().any(|l| l.starts_with(banned)), "banned dependency: {banned}");
    }
}
```

- [ ] **Step 8: Minimal `main.rs` and `lib.rs`; build and test**

`lib.rs` declares `pub mod input; pub mod tag; pub mod tree; pub mod parse; pub mod oid; pub mod value; pub mod search; pub mod encode; pub mod document; pub mod dump; pub mod convert; pub mod hash; pub mod diff; pub mod schema;`, each an empty file for now. `main.rs` runs `eframe::run_native("Rusty ASN.1", …)` with an empty `CentralPanel`.
Run: `cargo test -p asn1-core --test no_c_deps && cargo build -p rusty-asn1`
Expected: PASS; build succeeds.

- [ ] **Step 9: Commit**

```bash
git add .gitignore Cargo.toml NOTICE.md crates app tools assets docs
git commit -m "chore: scaffold workspace, bundle data assets, guard against C crypto deps"
```

---

### Task 2: Input decoding

**Files:**
- Create: `crates/asn1-core/src/input.rs` (+ inline `#[cfg(test)] mod tests`)

**Interfaces:**
- Produces:
  - `pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;`
  - `pub enum InputFormat { Der, Pem, Base64, Hex }`
  - `pub struct Decoded { pub bytes: Vec<u8>, pub format: InputFormat, pub pem_labels: Vec<String> }`
  - `pub enum InputError { TooLarge(usize), Empty, NotRecognised }` (thiserror). `TooLarge`'s message is the Global Constraints text. `NotRecognised` reads: `This doesn't look like DER, PEM, Base64 or hex.`
  - `pub fn decode_input(raw: &[u8]) -> Result<Decoded, InputError>`: file bytes.
  - `pub fn decode_text(text: &str) -> Result<Decoded, InputError>`: pasted text; never treats input as DER.

**Detection order for `decode_input`:** size check; then DER if `parse::looks_like_der(raw)` is true (Task 3 provides it; until then, stub it to `false`); then `decode_text` on the UTF-8 (lossless) text; otherwise `NotRecognised`.
**Order in `decode_text`:**
1. PEM if the text contains `-----BEGIN `. Concatenate every block's decoded body in order and record each label.
2. Hex if, after removing whitespace, `:`, `,` and `0x`/`0X` prefixes, the remainder is non-empty, all hex digits and of even length.
3. Base64 if, after removing whitespace, it decodes as standard Base64 with padding.
4. Otherwise `NotRecognised`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn decode_text_hex_with_whitespace() {
    assert_eq!(decode_text("30 03\r\n02\t01 01").unwrap().bytes, vec![0x30, 3, 2, 1, 1]);
}
#[test] fn decode_text_hex_with_colons_and_prefixes() {
    assert_eq!(decode_text("30:03:02:01:01").unwrap().bytes, vec![0x30, 3, 2, 1, 1]);
    assert_eq!(decode_text("0x30, 0x03, 0x02, 0x01, 0x01").unwrap().bytes, vec![0x30, 3, 2, 1, 1]);
}
#[test] fn decode_text_bare_base64() {
    let d = decode_text("MAMCAQE=").unwrap();
    assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1]);
    assert!(matches!(d.format, InputFormat::Base64));
}
#[test] fn decode_text_pem_crlf() {
    let d = decode_text("-----BEGIN CERTIFICATE-----\r\nMAMCAQE=\r\n-----END CERTIFICATE-----\r\n").unwrap();
    assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1]);
    assert_eq!(d.pem_labels, vec!["CERTIFICATE".to_string()]);
}
#[test] fn decode_text_multiple_pem_blocks_concatenate() {
    let t = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
    let d = decode_text(t).unwrap();
    assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1, 0x30, 3, 2, 1, 2]);
    assert_eq!(d.pem_labels, vec!["A".to_string(), "B".to_string()]);
}
#[test] fn decode_text_rejects_invalid() {
    for bad in ["0Z", "123", "%%invalid%%", "   "] { assert!(decode_text(bad).is_err(), "{bad}"); }
}
#[test] fn decode_input_rejects_oversize() {
    let big = vec![0u8; MAX_INPUT_BYTES + 1];
    assert!(matches!(decode_input(&big), Err(InputError::TooLarge(_))));
}
```

- [ ] **Step 2: Run and confirm they fail.** Run: `cargo test -p asn1-core input::` Expected: FAIL (functions not defined).
- [ ] **Step 3: Implement `input.rs` as specified.** Use `base64ct::Base64` for standard Base64 decoding.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): decode DER, PEM, Base64 and hex input`

---

### Task 3: Tags, tree and lenient parser

**Files:**
- Create: `crates/asn1-core/src/tag.rs`, `src/tree.rs`, `src/parse.rs`, `crates/asn1-core/tests/fixtures.rs`

**Interfaces:**
- Produces (`tag.rs`):
  - `pub enum TagClass { Universal, Application, Context, Private }`
  - `pub struct Tag { pub class: TagClass, pub constructed: bool, pub number: u32 }`. `Tag` and `TagClass` derive `Debug, Clone, Copy, PartialEq, Eq, Hash`, and `NodeFamily` derives the same. `Tag` has `Tag::universal_name(&self) -> Option<&'static str>` (X.680 names such as `"SEQUENCE"`, `"OBJECT IDENTIFIER"`, `"UTF8String"`, `"UTCTime"`) and `Tag::display_name(&self) -> String`. `display_name` returns the universal name, or `"[0]"` (context), `"[APPLICATION 1]"`, `"[PRIVATE 2]"` or `"UNIVERSAL 31"` for unknown universal tags.
  - `pub enum NodeFamily { Sequence, Set, Encapsulated, Context, Application, Private, Integer, Enumerated, Boolean, Real, Oid, String, Time, BitString, OctetString, Null, Unknown, Malformed }`. `NodeFamily::icon_name(&self) -> &'static str` returns the file stem in `assets/icons/node/` (for example `"bit-string"`). The tag → family mapping is the table in `assets/README.md`.
- Produces (`tree.rs`):
  - `pub type NodeId = usize;`
  - `pub struct Node { pub tag: Tag, pub tag_bytes: std::ops::Range<usize>, pub start: usize, pub content_start: usize, pub content_end: usize, pub end: usize, pub indefinite: bool, pub encapsulated: bool, pub parent: Option<NodeId>, pub children: Vec<NodeId>, pub depth: u16, pub error: Option<String> }`
    - `header_len()`, `content_len()` and `len()` return `usize`.
    - `family(&self) -> NodeFamily`: `Malformed` if `error` is set; `Encapsulated` if `encapsulated`; otherwise from the tag.
  - `pub struct NodePath(pub Vec<usize>)`: the root index followed by child indices. Implements `Clone, Eq, Hash, Ord, Debug`.
  - `pub struct Tree { pub nodes: Vec<Node>, pub roots: Vec<NodeId>, pub trailing_padding: usize }`, with these methods:
    - `node(&self, NodeId) -> &Node`
    - `count(&self) -> usize`
    - `preorder(&self) -> impl Iterator<Item = NodeId> + '_`
    - `node_at(&self, offset: usize) -> Option<NodeId>`: the deepest node with `start <= offset < end`.
    - `path_of(&self, NodeId) -> NodePath`
    - `by_path(&self, &NodePath) -> Option<NodeId>`
    - `next_sibling(&self, NodeId) -> Option<NodeId>`
    - `ancestors(&self, NodeId) -> impl Iterator<Item = NodeId>` (nearest first)
- Produces (`parse.rs`):
  - `pub struct ParseError { pub offset: usize, pub message: String }`
  - `pub fn parse(bytes: &[u8]) -> Result<Tree, ParseError>`
  - `pub fn looks_like_der(bytes: &[u8]) -> bool`: true when `parse` succeeds, the first root has no error, and the roots plus trailing zero padding cover the whole input.

**Parser rules (these determine the fixture counts below):**
- **Tag:** low 5 bits = 31 means a multi-byte base-128 tag number.
- **Length:**
  - Short form, or long form with 1–4 length bytes.
  - More than 4 length bytes: malformed, message `length field is longer than 4 bytes`.
  - `0x80` (indefinite) is valid only for constructed tags. On a primitive it is malformed, message `indefinite length on a primitive element`.
  - Indefinite content ends at the first child element that is exactly `00 00` (EOC). The EOC is not a child: `content_end` is the EOC's start and `end` is after the EOC.
- **Declared length beyond the available bytes:** the node gets `error = "declared length {n} exceeds the {m} bytes available"`, its `content_end` and `end` are clamped to the parent's end, and it gets no children.
- **Children of a constructed node:** parsed sequentially across the content. If a child header cannot be read, a malformed child covering the rest of the parent content is added, with message `unreadable element header`.
- **Encapsulation** (must match ASN1Viewer exactly). A primitive, universal OCTET STRING (range = content) or BIT STRING (range = content minus its first byte) gets children when all of these hold:
  - the range is at least 2 bytes;
  - exactly one element spans the whole range;
  - its tag byte is not `0x00`;
  - if that element is constructed, its content is tiled by elements, checked one level deep, with the last element ending exactly at the content end. Empty content counts as tiled.
  
  Then `encapsulated = true` and the children are parsed with the full parser.
- **Top level:** parse elements one after another into `roots`. If the remaining bytes are all `0x00`, store their count in `trailing_padding` and stop. If a later root cannot be read, add one malformed root covering the rest, with message `trailing data is not valid ASN.1`. If the first header cannot be read at all, return `Err(ParseError)`.

- [ ] **Step 1: Write failing unit tests.** These are ported from ASN1Viewer `Program.cs`, using offsets relative to the bytes passed.

```rust
fn hex(s: &str) -> Vec<u8> { crate::input::decode_text(s).unwrap().bytes }
fn offs(t: &Tree, id: NodeId) -> (usize, usize, usize, usize) {
    let n = t.node(id); (n.start, n.end, n.content_start, n.content_end)
}
#[test] fn structure_offsets() {
    let t = parse(&hex("30 08 02 01 2A 04 03 61 62 63")).unwrap();
    let r = t.roots[0];
    assert_eq!(t.node(r).children.len(), 2);
    assert_eq!(offs(&t, r), (0, 10, 2, 10));
    assert_eq!(offs(&t, t.node(r).children[0]), (2, 5, 4, 5));
    assert_eq!(offs(&t, t.node(r).children[1]), (5, 10, 7, 10));
    assert_eq!(t.count(), 3);
}
#[test] fn embedded_octet_and_bit_string() {
    let t = parse(&hex("04 03 02 01 2A")).unwrap();
    assert!(t.node(0).encapsulated);
    assert_eq!(offs(&t, t.node(0).children[0]), (2, 5, 4, 5));
    let t = parse(&hex("03 04 00 02 01 2A")).unwrap();
    assert_eq!(offs(&t, t.node(0).children[0]), (3, 6, 5, 6));
}
#[test] fn indefinite_length() {
    let t = parse(&hex("30 80 02 01 2A 00 00")).unwrap();
    let r = t.roots[0];
    assert!(t.node(r).indefinite);
    assert_eq!(t.node(r).children.len(), 1);
    assert_eq!(offs(&t, r), (0, 7, 2, 5));
}
#[test] fn multi_byte_tag() {
    let t = parse(&hex("BF 85 3D 03 02 01 01")).unwrap();
    let n = t.node(0);
    assert_eq!((n.tag.number, n.tag.class, n.tag_bytes.len()), (701, TagClass::Context, 3));
    assert_eq!(offs(&t, 0), (0, 7, 4, 7));
}
#[test] fn truncated_is_malformed_not_panic() {
    let t = parse(&hex("30 03 02 01")).unwrap();
    assert!(t.node(0).error.as_deref().unwrap().contains("exceeds"));
}
#[test] fn trailing_zero_padding_is_ignored() {
    let t = parse(&hex("30 03 02 01 01 00 00 00")).unwrap();
    assert_eq!((t.roots.len(), t.trailing_padding), (1, 3));
}
#[test] fn parse_never_panics_on_any_prefix() {
    let der = crate::input::decode_input(include_bytes!("../../../assets/samples/X509.cer")).unwrap().bytes;
    for n in 0..=der.len() { let _ = parse(&der[..n]); }
    for i in 0..der.len() { let mut d = der.clone(); d[i] ^= 0xFF; let _ = parse(&d); }
}
#[test] fn node_at_returns_deepest() {
    let t = parse(&hex("30 08 02 01 2A 04 03 61 62 63")).unwrap();
    assert_eq!(t.node_at(4), Some(t.node(0).children[0]));
    assert_eq!(t.node_at(0), Some(0));
}
```

- [ ] **Step 2: Write the failing fixture test** (`tests/fixtures.rs`)

Read `tests/fixtures/samples.tsv`, skipping lines that start with `#`. For each row `fixture|decoded bytes|root tag|root children|total nodes|root end`, resolve `samples/X` to `assets/samples/X` and `regressions/X` to `tests/fixtures/regressions/X`. Then:
- decode with `decode_input`;
- assert `bytes.len()` equals the decoded-bytes column;
- assert the first root's tag byte (`bytes[root.start]`) equals the root-tag column, its `children.len()` equals the root-children column, and its `end` equals the root-end column;
- assert the total node count equals the total-nodes column, where the count covers the first root's subtree only.

Name it `#[test] fn asn1viewer_fixtures_match()`, and report every failing row in one assertion message.

- [ ] **Step 3: Run and confirm they fail.** Run: `cargo test -p asn1-core parse:: --test fixtures`. Expected: FAIL.
- [ ] **Step 4: Implement `tag.rs`, `tree.rs` and `parse.rs` following the rules above.** Make the parser iterative over the node arena, using an explicit stack for constructed content, so deep nesting can't overflow the call stack.
- [ ] **Step 5: Wire `input::decode_input` to `parse::looks_like_der`.**
- [ ] **Step 6: Run the tests.** Run: `cargo test -p asn1-core`. Expected: PASS, including all 22 fixture rows.
- [ ] **Step 7: Commit** `feat(core): lenient BER/DER parser with encapsulation and fixtures`

---

### Task 4: OIDs and value previews

**Files:**
- Create: `crates/asn1-core/src/oid.rs`, `src/value.rs`, `src/search.rs`

**Interfaces:**
- Consumes: `Tree`, `Node`, `Tag` (Task 3).
- Produces (`oid.rs`):
  - `pub fn decode_oid(content: &[u8]) -> Result<String, OidError>`
  - `pub fn encode_oid(dotted: &str) -> Result<Vec<u8>, OidError>`. The first arc must be 0–2; when the first arc is below 2, the second must be below 40; there must be at least 2 arcs; arcs are `u128`.
  - `pub enum OidSource { Builtin, User }`
  - `pub struct OidRegistry`, with these methods:
    - `builtin() -> Self`: parses `include_str!("../../../assets/data/oids.txt")`.
    - `name(&self, dotted: &str) -> Option<&str>`: user entries win.
    - `set_user(&mut self, dotted: &str, name: &str) -> Result<(), OidError>`: validates via `encode_oid`.
    - `remove_user(&mut self, dotted: &str)`
    - `user_entries(&self) -> &std::collections::BTreeMap<String, String>`
    - `search(&self, query: &str, limit: usize) -> Vec<(String, String, OidSource)>`: case-insensitive match on dotted or name.
    - `load_user(&mut self, path: &std::path::Path) -> std::io::Result<()>` and `save_user(&self, path: &std::path::Path) -> std::io::Result<()>`: a JSON object mapping dotted to name. A missing file means empty.
- Produces (`value.rs`):
  - `pub struct ViewOptions { pub integer_as_hex: bool, pub iso_dates: bool, pub raw_hex: bool, pub max_preview_bytes: usize }`, where `Default` gives `false, false, false, 256`. With `raw_hex`, every primitive previews as uppercase content hex (truncated with `…`), the spec's "hex vs decoded content" toggle.
  - `pub fn preview(tree: &Tree, bytes: &[u8], id: NodeId, oids: &OidRegistry, opts: &ViewOptions) -> String`
- Produces (`search.rs`): `pub fn find(tree: &Tree, bytes: &[u8], oids: &OidRegistry, opts: &ViewOptions, query: &str) -> Vec<NodeId>`. The match is case-insensitive substring over `display_name`, `preview` and dotted OID, in pre-order.

**Preview rules (pinned by tests):**
- INTEGER/ENUMERATED: signed big-endian (two's complement), decimal via num-bigint; with `integer_as_hex`, `0x` + uppercase content hex.
- BOOLEAN: `true` for non-zero, `false` for `00`, `(no value)` when empty.
- OID: `dotted name`, or just `dotted` when unknown.
- NULL and constructed nodes: an empty string.
- UTCTime: `YYMMDDhhmm[ss]Z`, where years below 50 map to 20YY and the rest to 19YY. GeneralizedTime: `YYYYMMDDhhmm[ss[.f]]Z`. Show as `2026-01-01 00:00:00 UTC`, or `2026-01-01T00:00:00Z` with `iso_dates`. Unparseable times show their raw text.
- Text strings: UTF8String as UTF-8, BMPString as UTF-16BE, UniversalString as UTF-32BE, the rest as Latin-1. Truncate to `max_preview_bytes` with `…` appended.
- OCTET STRING: printable ASCII (0x20–0x7E plus tab) as text, otherwise `({n} bytes) ` + uppercase hex of the first `max_preview_bytes` bytes, with `…` if cut. An encapsulated node shows `({n} bytes) encapsulated`.
- BIT STRING: `({unused} unused bits) ` + hex, or `({n} bytes) encapsulated`.
- Malformed nodes show their `error` text.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn oid_roundtrip() {
    assert_eq!(decode_oid(&[0x55, 0x04, 0x03]).unwrap(), "2.5.4.3");
    assert_eq!(encode_oid("1.2.840.113549.1.1.11").unwrap(), hex::decode("2a864886f70d01010b").unwrap());
    assert!(encode_oid("3.1").is_err() && encode_oid("1.40").is_err() && encode_oid("1").is_err());
}
#[test] fn registry_user_overrides_builtin() {
    let mut r = OidRegistry::builtin();
    assert_eq!(r.name("2.5.4.3"), Some("commonName"));
    r.set_user("2.5.4.3", "CN").unwrap();
    assert_eq!(r.name("2.5.4.3"), Some("CN"));
}
#[test] fn previews() {
    let o = OidRegistry::builtin(); let v = ViewOptions::default();
    let p = |h: &str| { let b = crate::input::decode_text(h).unwrap().bytes; let t = crate::parse::parse(&b).unwrap(); preview(&t, &b, 0, &o, &v) };
    assert_eq!(p("02 01 2A"), "42");
    assert_eq!(p("02 01 FF"), "-1");
    assert_eq!(p("01 01 FF"), "true");
    assert_eq!(p("01 00"), "(no value)");
    assert_eq!(p("06 03 55 04 03"), "2.5.4.3 commonName");
    assert_eq!(p("17 0D 32 36 30 31 30 31 30 30 30 30 30 30 5A"), "2026-01-01 00:00:00 UTC");
    assert_eq!(p("0C 02 68 69"), "hi");
    assert_eq!(p("04 02 00 FF"), "(2 bytes) 00FF");
    assert_eq!(p("03 02 07 80"), "(7 unused bits) 80");
}
#[test] fn integer_hex_and_iso_dates() {
    let o = OidRegistry::builtin(); let v = ViewOptions { integer_as_hex: true, iso_dates: true, ..Default::default() };
    let b = crate::input::decode_text("30 12 02 01 2A 17 0D 32 36 30 31 30 31 30 30 30 30 30 30 5A").unwrap().bytes;
    let t = crate::parse::parse(&b).unwrap();
    assert_eq!(preview(&t, &b, 1, &o, &v), "0x2A");
    assert_eq!(preview(&t, &b, 2, &o, &v), "2026-01-01T00:00:00Z");
}
#[test] fn search_finds_oid_by_name() {
    let o = OidRegistry::builtin();
    let b = crate::input::decode_text("30 05 06 03 55 04 03").unwrap().bytes;
    let t = crate::parse::parse(&b).unwrap();
    assert_eq!(crate::search::find(&t, &b, &o, &ViewOptions::default(), "COMMONname"), vec![1]);
}
```

- [ ] **Step 2: Run and confirm they fail.** Run: `cargo test -p asn1-core oid:: value:: search::`. Expected: FAIL.
- [ ] **Step 3: Implement `oid.rs`, `value.rs` and `search.rs`.**
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): OID registry, value previews and search`

---

### Task 5: Encoding primitives

**Files:**
- Create: `crates/asn1-core/src/encode.rs`

**Interfaces:**
- Consumes: `Tag` (Task 3), `encode_oid` (Task 4).
- Produces:
  - `pub fn encode_length(len: usize) -> Vec<u8>`: DER minimal form.
  - `pub fn encode_tag(tag: &Tag) -> Vec<u8>`
  - `pub fn encode_tlv(tag: &Tag, content: &[u8]) -> Vec<u8>`
  - `pub enum ValueInput { Integer(String), Boolean(bool), Oid(String), Utf8(String), Printable(String), Ia5(String), Bmp(String), Visible(String), Numeric(String), UtcTime(chrono::NaiveDateTime), GeneralizedTime(chrono::NaiveDateTime), BitString { unused: u8, bytes: Vec<u8> }, Raw(Vec<u8>), Null }`. `Integer` takes decimal (optionally negative) or `0x` hex.
  - `pub fn encode_value(v: &ValueInput) -> Result<Vec<u8>, EncodeError>`: content bytes only.
  - `pub fn value_input_for(tag: &Tag, content: &[u8]) -> ValueInput`: the editor's starting value for an existing node; unknown types become `Raw`.
  - `pub enum EncodeError`: one variant per validation failure. The message names the field and the rule, for example `PrintableString allows A–Z, a–z, 0–9, space and ' ( ) + , - . / : = ?`.

**Rules:**
- INTEGER: minimal two's complement.
- UTCTime: only years 1950–2049, formatted `%y%m%d%H%M%SZ`.
- GeneralizedTime: `%Y%m%d%H%M%SZ`.
- BIT STRING: `unused` must be 0–7, and 0 when `bytes` is empty.
- IA5: ASCII only. NumericString: digits and space. VisibleString: 0x20–0x7E.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn lengths() {
    assert_eq!(encode_length(0x7F), vec![0x7F]);
    assert_eq!(encode_length(0x80), vec![0x81, 0x80]);
    assert_eq!(encode_length(0x100), vec![0x82, 0x01, 0x00]);
}
#[test] fn high_tag_number() {
    let t = Tag { class: TagClass::Context, constructed: true, number: 701 };
    assert_eq!(encode_tag(&t), vec![0xBF, 0x85, 0x3D]);
}
#[test] fn integers() {
    assert_eq!(encode_value(&ValueInput::Integer("127".into())).unwrap(), vec![0x7F]);
    assert_eq!(encode_value(&ValueInput::Integer("128".into())).unwrap(), vec![0x00, 0x80]);
    assert_eq!(encode_value(&ValueInput::Integer("-129".into())).unwrap(), vec![0xFF, 0x7F]);
    assert_eq!(encode_value(&ValueInput::Integer("0x00FF".into())).unwrap(), vec![0x00, 0xFF]);
}
#[test] fn validation_errors() {
    assert!(encode_value(&ValueInput::Printable("a@b".into())).is_err());
    assert!(encode_value(&ValueInput::BitString { unused: 8, bytes: vec![0] }).is_err());
    let d = chrono::NaiveDate::from_ymd_opt(2050, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
    assert!(encode_value(&ValueInput::UtcTime(d)).is_err());
}
#[test] fn value_input_roundtrip() {
    let tag = Tag { class: TagClass::Universal, constructed: false, number: 2 };
    let v = value_input_for(&tag, &[0x00, 0x80]);
    assert_eq!(encode_value(&v).unwrap(), vec![0x00, 0x80]);
}
```

- [ ] **Step 2: Run and confirm they fail.** Expected: FAIL.
- [ ] **Step 3: Implement `encode.rs`.**
- [ ] **Step 4: Run the tests.** Run: `cargo test -p asn1-core encode::`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): DER encoding primitives and typed value encoding`

---

### Task 6: Document editing with undo/redo

**Files:**
- Create: `crates/asn1-core/src/document.rs`

**Interfaces:**
- Consumes: `parse`, `Tree`, `NodeId`, `NodePath` (Task 3); `encode_length` (Task 5).
- Produces:
  - `pub struct Splice { pub offset: usize, pub old: Vec<u8>, pub new: Vec<u8> }`
  - `pub struct Edit { pub label: String, pub splices: Vec<Splice> }`: splices are listed in the order they were applied, which is descending offset.
  - `pub enum InsertPos { Before(NodeId), After(NodeId), LastChild(NodeId) }`
  - `pub enum EditError { NotPrimitive, NotContainer, NotSingleElement, OnlyRoot, Parse(String) }`, with these messages:
    - `NotPrimitive`: `Only primitive elements have an editable value. Edit the children instead.`
    - `NotContainer`: `This element can't contain children.`
    - `NotSingleElement`: `The pasted data must be exactly one complete ASN.1 element.`
    - `OnlyRoot`: `Can't delete the only top-level element.`
  - `pub struct Document`, with these methods:
    - `from_bytes(Vec<u8>) -> Result<Self, ParseError>`
    - `bytes(&self) -> &[u8]`
    - `tree(&self) -> &Tree`
    - `element_bytes(&self, NodeId) -> &[u8]`
    - `content_bytes(&self, NodeId) -> &[u8]`
    - `is_dirty(&self) -> bool`
    - `mark_saved(&mut self)`
    - `set_content(&mut self, NodeId, Vec<u8>) -> Result<bool, EditError>`: `Ok(false)` when the content is identical, which records no edit. It is allowed on primitives, including encapsulated OCTET/BIT STRINGs, whose children are re-derived.
    - `replace_element(&mut self, NodeId, Vec<u8>) -> Result<NodeId, EditError>`
    - `insert(&mut self, InsertPos, Vec<u8>) -> Result<NodeId, EditError>`: `LastChild` is valid for constructed nodes and encapsulated nodes.
    - `delete(&mut self, NodeId) -> Result<(), EditError>`
    - `undo(&mut self) -> bool`, `redo(&mut self) -> bool`, `can_undo(&self) -> bool`, `can_redo(&self) -> bool`
  - Dirty tracking: `revision` counts applied edits, undo decrements it, and `is_dirty` is `revision != saved_revision`. Any new edit clears the redo stack.

**Edit algorithm** (used by every mutating method):
1. Build the target splice: the node's own content splice (`set_content`), whole-element splice (`replace_element`/`delete`) or insertion splice of length 0 (`insert`), each with a byte delta `d`. For `set_content` on a definite node, also replace the node's length bytes with `encode_length(new_len)`, keeping its original tag bytes.
2. Walk the parent chain from nearest to root. For each definite-length ancestor `a`, replace its length bytes (`a.tag_bytes.end .. a.content_start`) with `encode_length(a.content_len() + d)`, then add the header-size change to `d`. Skip indefinite ancestors.
3. Apply splices from the highest offset to the lowest. They never overlap, because every ancestor header lies before the target.
4. Re-parse. Map the edited node back by `NodePath`, adjusted for inserts and deletes. Push the `Edit` to the undo stack.
5. Undo applies the inverse splices (`old` and `new` swapped) in reverse order and re-parses. Redo re-applies.
6. `replace_element` and `insert` need the new bytes to parse as exactly one root with no error and no trailing data; otherwise `NotSingleElement`.

- [ ] **Step 1: Write failing tests** (cases 1–4 are ported from ASN1Viewer)

```rust
fn doc(h: &str) -> Document { Document::from_bytes(crate::input::decode_text(h).unwrap().bytes).unwrap() }
fn hx(h: &str) -> Vec<u8> { crate::input::decode_text(h).unwrap().bytes }
#[test] fn edit_same_length() {
    let mut d = doc("30 06 02 01 01 04 01 41");
    assert!(!d.set_content(1, hx("01")).unwrap());
    assert!(d.set_content(1, hx("02")).unwrap());
    assert_eq!(d.bytes(), hx("30 06 02 01 02 04 01 41"));
}
#[test] fn edit_resize_grow_and_shrink() {
    let mut d = doc("30 08 30 03 04 01 41 02 01 01");
    d.set_content(2, hx("41 42 43")).unwrap();
    assert_eq!(d.bytes(), hx("30 0A 30 05 04 03 41 42 43 02 01 01"));
    d.set_content(2, vec![]).unwrap();
    assert_eq!(d.bytes(), hx("30 07 30 02 04 00 02 01 01"));
}
#[test] fn edit_long_length() {
    let mut d = doc("30 06 04 01 41 02 01 01");
    d.set_content(1, vec![0x41; 128]).unwrap();
    let mut want = hx("30 81 86 04 81 80"); want.extend([0x41; 128]); want.extend(hx("02 01 01"));
    assert_eq!(d.bytes(), want);
    d.set_content(1, hx("41")).unwrap();
    assert_eq!(d.bytes(), hx("30 06 04 01 41 02 01 01"));
}
#[test] fn ancestor_length_crosses_long_form_boundaries() {
    // SEQUENCE { SEQUENCE { OCTET STRING (123 bytes) } }: inner content 125, outer 127
    let mut b = hx("30 7F 30 7D 04 7B"); b.extend([0u8; 123]);
    let mut d = Document::from_bytes(b).unwrap();
    d.set_content(2, vec![0u8; 252]).unwrap(); // octet 252 → inner 255 → outer 258
    let bytes = d.bytes();
    assert_eq!(&bytes[..9], &hx("30 82 01 02 30 81 FF 04 81")[..]);
    assert_eq!(bytes[9], 0xFC);
}
#[test] fn edit_inside_encapsulated_updates_all_ancestors() {
    // SEQUENCE { OCTET STRING { SEQUENCE { INTEGER 1 } } }
    let mut d = doc("30 07 04 05 30 03 02 01 01");
    let int = d.tree().preorder().last().unwrap();
    d.set_content(int, hx("01 00")).unwrap();
    assert_eq!(d.bytes(), hx("30 08 04 06 30 04 02 02 01 00"));
    assert!(d.tree().node(1).encapsulated);
}
#[test] fn indefinite_ancestor_keeps_header() {
    let mut d = doc("30 80 02 01 01 00 00");
    d.set_content(1, hx("01 02")).unwrap();
    assert_eq!(d.bytes(), hx("30 80 02 02 01 02 00 00"));
}
#[test] fn insert_delete_undo_redo_roundtrip() {
    let original = hx("30 03 02 01 01");
    let mut d = Document::from_bytes(original.clone()).unwrap();
    d.insert(InsertPos::LastChild(0), hx("05 00")).unwrap();
    assert_eq!(d.bytes(), hx("30 05 02 01 01 05 00"));
    d.delete(1).unwrap();
    assert_eq!(d.bytes(), hx("30 02 05 00"));
    assert!(d.undo() && d.undo());
    assert_eq!(d.bytes(), original); assert!(!d.is_dirty());
    assert!(d.redo()); assert_eq!(d.bytes(), hx("30 05 02 01 01 05 00"));
}
#[test] fn rejects_bad_inserts_and_root_delete() {
    let mut d = doc("30 03 02 01 01");
    assert!(matches!(d.insert(InsertPos::After(1), hx("02 01")), Err(EditError::NotSingleElement)));
    assert!(matches!(d.insert(InsertPos::LastChild(1), hx("05 00")), Err(EditError::NotContainer)));
    assert!(matches!(d.delete(0), Err(EditError::OnlyRoot)));
}
#[test] fn unchanged_roundtrip_is_byte_identical() {
    for name in ["X509.cer", "PKCS12.pfx", "PKCS7_SignedData.txt"] {
        let raw = std::fs::read(format!("{}/../../assets/samples/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let bytes = crate::input::decode_input(&raw).unwrap().bytes;
        assert_eq!(Document::from_bytes(bytes.clone()).unwrap().bytes(), &bytes[..]);
    }
}
```

- [ ] **Step 2: Run and confirm they fail.** Expected: FAIL.
- [ ] **Step 3: Implement `document.rs` following the algorithm above.**
- [ ] **Step 4: Run the tests.** Run: `cargo test -p asn1-core document::`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(core): splice-based editing that re-encodes only edited paths, with undo/redo`

---

### Task 7: Text dumps

**Files:**
- Create: `crates/asn1-core/src/dump.rs`

**Interfaces:**
- Consumes: `Tree`, `OidRegistry`, `decode_oid`.
- Produces: `pub fn dump_openssl(tree: &Tree, bytes: &[u8], oids: &OidRegistry) -> String` and `pub fn dump_certutil(tree: &Tree, bytes: &[u8], oids: &OidRegistry) -> String`. Both walk every root in pre-order, including encapsulated children.

**OpenSSL style** (matches `openssl asn1parse` byte for byte for simple input):
- Line format: `format!("{:>5}:d={:<2} hl={} l={:>4} {}: {:<18}", start, depth, header_len, content_len, "cons"|"prim", NAME)`, followed by the value for primitives.
- Indefinite lengths print `l=inf ` in place of the number.
- Names:
  - Universal types: `SEQUENCE`, `SET`, `INTEGER`, `BOOLEAN`, `OBJECT`, `NULL`, `OCTET STRING`, `BIT STRING`, `UTF8STRING`, `PRINTABLESTRING`, `IA5STRING`, `T61STRING`, `BMPSTRING`, `UTCTIME`, `GENERALIZEDTIME`, `ENUMERATED`, `VISIBLESTRING`, `NUMERICSTRING`, `UNIVERSALSTRING`, `GENERALSTRING`.
  - Other classes: `cont [ n ]`, `appl [ n ]`, `priv [ n ]`.
- Values:
  - INTEGER/ENUMERATED: `:` + uppercase hex.
  - BOOLEAN: `:` + decimal byte.
  - OBJECT: `:` + registry name, or the dotted OID when unknown.
  - Strings and times: `:` + raw text.
  - OCTET STRING: `[HEX DUMP]:` + uppercase hex.
  - BIT STRING and NULL: no value.
- Every line ends with `\n`.

**certutil style:**
- **Header line:** `format!("{:04x}: {}{}", start, "   ".repeat(depth), header_hex)`, padded with spaces to width 48, then `format!("; {} ({:x} Bytes)", NAME, content_len)`. `header_hex` is the node's actual header bytes, lowercase and space-separated. Names: `SEQUENCE`, `SET`, `INTEGER`, `BOOLEAN`, `OBJECT_ID`, `NULL`, `OCTET_STRING`, `BIT_STRING`, `UTF8_STRING`, `PRINTABLE_STRING`, `IA5_STRING`, `T61_STRING`, `BMP_STRING`, `UTC_TIME`, `GENERALIZED_TIME`, `ENUMERATED`, `[n]`, `APPLICATION[n]` and `PRIVATE[n]`.
- **Content lines** (primitive, non-encapsulated, non-empty): `bar` is empty at depth 0, otherwise `"|  "` if the node has a next sibling and `"   "` if not. For each 16-byte chunk: `format!("{:04x}: {}{}{}", content_start + 16*i, indent, bar, chunk_hex)`. Except for BOOLEAN/INTEGER/ENUMERATED/OID, pad the line to width 64 and append `"; "` plus ASCII, with non-printable bytes as `.`.
- **Extra line for OIDs:** `" ".repeat(6) + indent + bar + "   ; " + dotted + (" " + name if known)`.
- **Extra line for strings and times:** `" ".repeat(6) + indent + bar + "   ; \"" + decoded + "\""`.

- [ ] **Step 1: Write failing tests**

```rust
fn fixture() -> (Tree, Vec<u8>) { let b = crate::input::decode_text("30 0c 02 01 2a 06 03 55 04 03 0c 02 68 69").unwrap().bytes; (crate::parse::parse(&b).unwrap(), b) }
#[test] fn openssl_format() {
    let (t, b) = fixture();
    assert_eq!(dump_openssl(&t, &b, &OidRegistry::builtin()),
        "    0:d=0  hl=2 l=  12 cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim: INTEGER           :2A\n    5:d=1  hl=2 l=   3 prim: OBJECT            :commonName\n   10:d=1  hl=2 l=   2 prim: UTF8STRING        :hi\n");
}
#[test] fn certutil_format() {
    let (t, b) = fixture();
    assert_eq!(dump_certutil(&t, &b, &OidRegistry::builtin()),
        "0000: 30 0c                                     ; SEQUENCE (c Bytes)\n0002:    02 01                                  ; INTEGER (1 Bytes)\n0004:    |  2a\n0005:    06 03                                  ; OBJECT_ID (3 Bytes)\n0007:    |  55 04 03\n         |     ; 2.5.4.3 commonName\n000a:    0c 02                                  ; UTF8_STRING (2 Bytes)\n000c:       68 69                                               ; hi\n               ; \"hi\"\n");
}
#[test] fn indefinite_shows_inf() {
    let b = crate::input::decode_text("30 80 05 00 00 00").unwrap().bytes;
    assert!(dump_openssl(&crate::parse::parse(&b).unwrap(), &b, &OidRegistry::builtin()).contains("l=inf "));
}
```

- [ ] **Step 2: Run and confirm they fail.** Then **Step 3: Implement**, **Step 4: confirm the tests pass**, and **Step 5: Commit** `feat(core): OpenSSL- and certutil-style text dumps`.

---

### Task 8: Converter and hashes

**Files:**
- Create: `crates/asn1-core/src/convert.rs`, `src/hash.rs`

**Interfaces:**
- Produces (`convert.rs`):
  - `pub enum TextEncoding { Utf8, Utf16Le, Utf16Be, Latin1 }`
  - `pub enum BinaryFormat { Hex, HexSpaced, Base64, Pem(String), Text(TextEncoding) }`
  - `pub fn encode_as(bytes: &[u8], fmt: &BinaryFormat) -> Result<String, ConvertError>`: errors when the bytes aren't valid in the requested text encoding.
  - `pub fn decode_from(text: &str, fmt: &BinaryFormat) -> Result<Vec<u8>, ConvertError>`
- Formats:
  - `Hex`: uppercase, no separators.
  - `HexSpaced`: uppercase, bytes separated by spaces, a newline after every 16 bytes.
  - `Base64`: a single line.
  - `Pem(label)`: RFC 7468, 64-character lines, ending with a newline.
  - Decoding is lenient in the same ways as `input::decode_text`.
- Produces (`hash.rs`):
  - `pub enum HashAlg { Md5, Sha1, Sha256, Sha384, Sha512 }` with `HashAlg::ALL: [HashAlg; 5]` and `name(&self) -> &'static str` (`"MD5"`, `"SHA-1"` …).
  - `pub fn digest_hex(alg: HashAlg, data: &[u8]) -> String`: lowercase.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn hex_spaced_wraps_at_16() {
    let s = encode_as(&[0u8; 17], &BinaryFormat::HexSpaced).unwrap();
    assert_eq!(s, format!("{}\n00", ["00"; 16].join(" ")));
}
#[test] fn pem_roundtrip() {
    let pem = encode_as(&[0x30, 3, 2, 1, 1], &BinaryFormat::Pem("CERTIFICATE".into())).unwrap();
    assert_eq!(pem, "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n");
    assert_eq!(decode_from(&pem, &BinaryFormat::Pem("CERTIFICATE".into())).unwrap(), vec![0x30, 3, 2, 1, 1]);
}
#[test] fn utf16_text() {
    assert_eq!(decode_from("hi", &BinaryFormat::Text(TextEncoding::Utf16Be)).unwrap(), vec![0, b'h', 0, b'i']);
}
#[test] fn digests() {
    assert_eq!(crate::hash::digest_hex(HashAlg::Sha256, b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(crate::hash::digest_hex(HashAlg::Md5, b"abc"), "900150983cd24fb0d6963f7d28e17f72");
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**, and **Step 5: Commit** `feat(core): binary converter and node digests`.

---

### Task 9: ASN.1 module notation parser

**Files:**
- Create: `crates/asn1-core/src/schema/mod.rs`, `schema/lexer.rs`, `schema/ast.rs`, `schema/parser.rs`

**Interfaces:**
- Consumes: `Tag`, `TagClass` (Task 3).
- Produces (`ast.rs`):
  - `pub enum TaggingDefault { Explicit, Implicit, Automatic }`
  - `pub enum TagMode { Explicit, Implicit }`
  - `pub struct Field { pub name: String, pub ty: Type, pub optional: bool, pub has_default: bool }`
  - `pub enum Type { Sequence(Vec<Field>), Set(Vec<Field>), Choice(Vec<Field>), SequenceOf(Box<Type>), SetOf(Box<Type>), Tagged { class: TagClass, number: u32, mode: Option<TagMode>, inner: Box<Type> }, Builtin(Tag), Reference(String), Any }`
  - `pub struct Module { pub name: String, pub tagging: TaggingDefault, pub types: Vec<(String, Type)> }`
  - All AST types derive `Debug, Clone, PartialEq`.
- Produces (`parser.rs`): `pub fn parse_module(text: &str) -> Result<Module, SchemaError>`, where `SchemaError { line: usize, message: String }`.

**Grammar subset:**
- **Comments:** `--` to end of line or to the next `--`.
- **Module header:** `Name { oid } DEFINITIONS [EXPLICIT|IMPLICIT|AUTOMATIC TAGS] ::= BEGIN … END`.
- **Skipped:** `IMPORTS … ;` and `EXPORTS … ;`.
- **Type assignments** (`UpperName ::= Type`) are parsed. Value assignments (a lowercase first token) and information-object or class assignments (`ALL-CAPS-NAME ::= CLASS {…}` or `UpperName UPPER-CLASS ::= {…}`) are skipped by balancing brackets until the next assignment start.
- **Types:**
  - Built-ins: `BOOLEAN`, `INTEGER`, `BIT STRING`, `OCTET STRING`, `NULL`, `OBJECT IDENTIFIER`, `REAL`, `ENUMERATED`, `UTF8String`, `PrintableString`, `IA5String`, `T61String`/`TeletexString`, `BMPString`, `UniversalString`, `VisibleString`, `NumericString`, `GeneralString`, `UTCTime`, `GeneralizedTime`.
  - `SEQUENCE {…}`, `SET {…}`, `CHOICE {…}`, `SEQUENCE [SIZE(…)] OF T`, `SET … OF T`, `[n]`/`[APPLICATION n]`/`[PRIVATE n]` with optional `IMPLICIT`/`EXPLICIT`.
  - These become `Type::Any`: `ANY [DEFINED BY x]`, `CLASS.&Field`-style open types, and parameterised references `Name{…}`.
- **Ignored decorations:** `(…)` constraints, `{…}` named-number lists after INTEGER/BIT STRING/ENUMERATED, `...` extension markers, `[[ … ]]` version brackets, `COMPONENTS OF`, `WITH COMPONENTS`.
- **Fields:** `name Type [OPTIONAL | DEFAULT value]`. Skip the default value by balancing brackets up to the next `,` or `}`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn ec_private_key_module() {
    let m = parse_module(include_str!("../../../../assets/asn1-modules/RFC5915_ECPrivateKey.txt")).unwrap();
    assert_eq!(m.tagging, TaggingDefault::Explicit);
    let (name, ty) = &m.types[0];
    assert_eq!(name, "ECPrivateKey");
    let Type::Sequence(f) = ty else { panic!() };
    assert_eq!(f.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["version", "privateKey", "parameters", "publicKey"]);
    assert!(f[0].has_default && f[2].optional && f[3].optional);
    assert!(matches!(&f[2].ty, Type::Tagged { class: TagClass::Context, number: 0, mode: None, .. }));
}
#[test] fn all_bundled_modules_parse() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/asn1-modules");
    let mut names = std::collections::HashSet::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.file_name().unwrap() == "Known_ASN1_Types.txt" { continue; }
        let m = parse_module(&std::fs::read_to_string(&p).unwrap()).unwrap_or_else(|e| panic!("{p:?}: {e:?}"));
        names.extend(m.types.into_iter().map(|(n, _)| n));
    }
    for want in ["Certificate", "TBSCertificate", "CertificateList", "CertificationRequest", "ContentInfo",
                 "SignedData", "PFX", "PrivateKeyInfo", "EncryptedPrivateKeyInfo", "RSAPrivateKey", "RSAPublicKey", "ECPrivateKey"] {
        assert!(names.contains(want), "missing {want}");
    }
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement the lexer and recursive-descent parser**, **Step 4: confirm the tests pass**. If a type named in the test lives under another name in the bundled files (for example `PrivateKeyInfo` versus `OneAsymmetricKey`), check that file. If it's absent, use the name the module actually defines in both the test and `Known_ASN1_Types.txt`, and record the substitution in the commit message.
- [ ] **Step 5: Commit** `feat(core): ASN.1 module notation parser for bundled modules`

---

### Task 10: Schema matching and field labels

**Files:**
- Create: `crates/asn1-core/src/schema/matcher.rs`; modify: `schema/mod.rs`

**Interfaces:**
- Consumes: `parse_module`, `Module`, `Type` (Task 9); `Tree`, `NodeId` (Task 3).
- Produces:
  - `pub struct Labels { pub type_name: String, pub fields: std::collections::HashMap<NodeId, String> }` with `Labels::path(&self, tree: &Tree, id: NodeId) -> String`. The path joins the field names from the root down with `.`, skipping unnamed nodes (for example `tbsCertificate.validity.notBefore`).
  - `pub struct SchemaSet { pub modules: Vec<Module> }`, with these methods:
    - `bundled() -> Self`: every `assets/asn1-modules/*.txt` via `include_str!`.
    - `known_roots(&self) -> Vec<&str>`: the order in `Known_ASN1_Types.txt`, followed by `CertificateList` and `CertificationRequest`, which that file lacks.
    - `resolve(&self, name: &str) -> Option<&Type>`
    - `match_type(&self, type_name: &str, tree: &Tree, bytes: &[u8], root: NodeId) -> Option<Labels>`
    - `auto_label(&self, tree: &Tree, bytes: &[u8], root: NodeId) -> Option<Labels>`: the first full match in `known_roots` order.

**Matching rules:**
- `Builtin(tag)`: universal class and the same number.
- `Reference`: resolved across all modules; an unresolved reference behaves like `Any`.
- `Any`: matches any single node.
- `Tagged`: the effective mode is the explicit `mode`. If none is given, use the module default, except that a tag on a `CHOICE`, an `Any` or an unresolved reference is always explicit (X.680 §31.2.7).
  - Explicit: the node must be constructed with that class/number and exactly one child matching `inner`.
  - Implicit: the node's class/number must equal the tag, and its constructed bit and content must match `inner` as if it carried `inner`'s tag.
- `Sequence`/`Set`: walk the children in order (SET is treated as ordered, which is acceptable for DER). A field is skipped when it is `optional || has_default` and the current child doesn't match. Every non-optional field must match, and no children may be left over.
- `SequenceOf`/`SetOf`: every child must match the element type.
- `Choice`: the first alternative that matches.
- A matched field records `fields[node] = field.name`; the root gets no field entry.
- Children of encapsulated nodes are left unlabelled.

- [ ] **Step 1: Write failing tests**

```rust
fn load(name: &str) -> (Tree, Vec<u8>) {
    let raw = std::fs::read(format!("{}/../../assets/samples/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let b = crate::input::decode_input(&raw).unwrap().bytes; (crate::parse::parse(&b).unwrap(), b)
}
#[test] fn certificate_is_labelled() {
    let (t, b) = load("X509.cer"); let s = SchemaSet::bundled();
    let l = s.auto_label(&t, &b, t.roots[0]).unwrap();
    assert_eq!(l.type_name, "Certificate");
    let tbs = t.node(t.roots[0]).children[0];
    assert_eq!(l.fields[&tbs], "tbsCertificate");
    let serial = t.node(tbs).children.iter().copied().find(|c| l.fields.get(c).map(String::as_str) == Some("serialNumber"));
    assert!(serial.is_some());
}
#[test] fn key_files_are_labelled() {
    let s = SchemaSet::bundled();
    for (f, want) in [("PKCS1_RSA_PRIVATE.pem", "RSAPrivateKey"), ("PKCS8_EC_PRIVATE.pem", "PrivateKeyInfo"), ("PKCS12.pfx", "PFX"), ("X509_CRL.crl", "CertificateList")] {
        let (t, b) = load(f);
        assert_eq!(s.auto_label(&t, &b, t.roots[0]).map(|l| l.type_name), Some(want.to_string()), "{f}");
    }
}
#[test] fn null_matches_nothing() {
    let b = vec![0x05, 0x00]; let t = crate::parse::parse(&b).unwrap();
    assert!(SchemaSet::bundled().auto_label(&t, &b, 0).is_none());
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**. Keep the type names consistent with whatever Task 9 recorded. `X509_CRL.crl` has 164k nodes and must label in under 2 s in a debug build, so match `SequenceOf` element types iteratively.
- [ ] **Step 5: Commit** `feat(core): schema matching labels nodes with field names`

---

### Task 11: Structural compare

**Files:**
- Create: `crates/asn1-core/src/diff.rs`

**Interfaces:**
- Consumes: `Document` (Task 6).
- Produces:
  - `pub enum DiffKind { Same, Changed, OnlyLeft, OnlyRight }`
  - `pub struct DiffRow { pub left: Option<NodeId>, pub right: Option<NodeId>, pub kind: DiffKind, pub depth: u16 }`
  - `pub fn diff(a: &Document, b: &Document) -> Vec<DiffRow>`: pre-order rows for side-by-side display.

**Algorithm:**
- Align the root lists, and the children of each aligned pair, with `similar::capture_diff_slices(Algorithm::Myers, …)`. The key is each child's `(tag, element_bytes)`; equal keys give `Same` subtrees, emitted recursively as `Same`.
- Within a replace run, pair children positionally while their tags are equal. Paired nodes recurse: a pair whose subtree has any difference is `Changed`, and a primitive pair whose content differs is `Changed`. Unpaired children become `OnlyLeft`/`OnlyRight` rows with their whole subtrees.

- [ ] **Step 1: Write failing tests**

```rust
fn d(h: &str) -> Document { Document::from_bytes(crate::input::decode_text(h).unwrap().bytes).unwrap() }
#[test] fn identical_is_all_same() { assert!(diff(&d("30 03 02 01 01"), &d("30 03 02 01 01")).iter().all(|r| r.kind == DiffKind::Same)); }
#[test] fn changed_value_marks_path() {
    let rows = diff(&d("30 06 02 01 01 05 00"), &d("30 06 02 01 02 05 00"));
    let kinds: Vec<_> = rows.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [DiffKind::Changed, DiffKind::Changed, DiffKind::Same]);
}
#[test] fn added_child() {
    let rows = diff(&d("30 03 02 01 01"), &d("30 05 02 01 01 05 00"));
    assert_eq!(rows.last().unwrap().kind, DiffKind::OnlyRight);
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement** (derive `Copy, PartialEq, Debug` on `DiffKind`), **Step 4: confirm they pass**, and **Step 5: Commit** `feat(core): structural compare of two documents`.

---

### Task 12: App shell: theme, fonts, icons, layout

**Files:**
- Create: `app/src/app.rs`, `app/src/theme.rs`, `app/src/fonts.rs`, `app/src/icons.rs`, `app/src/shell.rs`, `app/tests/ui.rs`; modify: `app/src/main.rs`

**Interfaces:**
- Consumes: `asn1_core::oid::OidRegistry`, `asn1_core::schema::SchemaSet`.
- Produces:
  - `theme.rs`:
    - `pub enum ThemePref { System, Light, Dark }` (serde)
    - `pub struct Palette { pub rust, steel, verdigris, brass, bluing, teal, slate, pewter, crimson, iron: egui::Color32 }` with `Palette::PATINA`, using the hex values in `assets/README.md`.
    - `pub fn apply(ctx: &egui::Context, pref: ThemePref)`
    - `pub fn tlv_tints(dark: bool) -> [egui::Color32; 3]`: rust, steel and verdigris at alpha 64 in light mode and 90 in dark mode.
    - `pub fn fg(ctx: &egui::Context) -> egui::Color32`
  - `fonts.rs`: `pub fn install(ctx: &egui::Context)`. Proportional is Inter-Regular, with egui's defaults as fallback. Monospace is JetBrains Mono. `FontFamily::Name("semibold".into())` is Inter-SemiBold.
  - `icons.rs`:
    - `pub fn ui(ctx: &egui::Context, name: &str) -> egui::ImageSource<'static>`: replaces `currentColor` with the current `fg` as `#RRGGBB` and caches the result by `(name, rgb)`. The URI is `bytes://icon/{name}-{rrggbb}.svg`.
    - `pub fn entity(ctx, name)`: the same substitution.
    - `pub fn node(family: NodeFamily)`, `pub fn status(name: &str)`, `pub fn illustration(ctx, name)`
    - The SVG table is built by a `macro_rules!` list of every file the app uses, each through `include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/…"))`. An unknown name panics in debug builds and shows nothing in release.
  - `app.rs`:
    - `pub enum Screen { Workbench, Tool(ToolKind), Settings, About }`
    - `pub enum ToolKind { Dump, Converter, Hashes, OidDictionary, Modules, Compare }`
    - `pub struct RustyApp`, with `pub fn new(cc: &eframe::CreationContext, args: Args) -> Self` and `pub fn new_for_test(ctx: &egui::Context, config_dir: std::path::PathBuf) -> Self`.
    - `RustyApp` implements `eframe::App`.
  - `main.rs`: `pub struct Args { pub files: Vec<PathBuf> }`, parsed from `std::env::args_os().skip(1)`. The viewport has title "Rusty ASN.1", inner size 1280×800, min size 960×600, and icon `eframe::icon_data::from_png_bytes(include_bytes!("../../assets/brand/generated/app-icon-256.png"))`.

**Layout (spec "GUI layout"):**
- **Left sidebar (200 pt):** `logo-mark.svg` and "Rusty ASN.1" in semibold; nav items Workbench (`nav-workbench`), Tools (`nav-tools`) and Settings (`settings`); a theme toggle at the bottom (`theme-light`/`theme-dark`). The certificate nav items arrive in Milestones 2 and 3; don't add placeholders.
- **Top:** a document tab bar. Each tab shows the `asn1-document` entity icon, its name and a `close` button, with a ● mark when the document is dirty. A `plus` button opens a new empty input-text document.
- **Bottom:** the status bar (content set by Task 15).
- **Centre:** the current screen.
- **Empty workbench:** the `empty-workbench` illustration, the title "Open ASN.1 data", the body "Drop a file here, paste PEM, Base64 or hex, or open a sample.", and the buttons "Open file…", "Paste text" and "Samples".

- [ ] **Step 1: Write failing UI tests** (`app/tests/ui.rs`, using `egui_kittest::Harness`)

```rust
fn harness() -> egui_kittest::Harness<'static, rusty_asn1::app::RustyApp> {
    let dir = tempfile::tempdir().unwrap().keep();
    egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| rusty_asn1::app::RustyApp::new_for_test(&cc.egui_ctx, dir))
}
#[test] fn launches_to_empty_workbench() {
    let mut h = harness(); h.run();
    h.get_by_label("Open ASN.1 data");
    h.get_by_label("Open file…");
}
#[test] fn sidebar_switches_to_tools() {
    let mut h = harness(); h.get_by_label("Tools").click(); h.run();
    assert!(matches!(h.state().screen, rusty_asn1::app::Screen::Tool(_)));
}
```

To make these tests possible, the app crate exposes a library target: `app/src/lib.rs` re-exports the modules, and `main.rs` calls `rusty_asn1::run(args)`.
- [ ] **Step 2: Run and confirm they fail.** Run: `cargo test -p rusty-asn1 --test ui`. Expected: FAIL.
- [ ] **Step 3: Implement the theme, fonts, icons, shell and app as specified.**
- [ ] **Step 4: Run the tests and a snapshot.** Add `h.snapshot("empty_workbench")` to the first test, then run it. Expected: PASS. Open `app/tests/snapshots/empty_workbench.png` and check the sidebar, illustration and fonts by eye in both themes, adding a dark-theme snapshot `empty_workbench_dark`.
- [ ] **Step 5: Commit** `feat(app): themed shell with sidebar, tabs, icons and empty state`

---

### Task 13: Settings, recent files and session recovery

**Files:**
- Create: `app/src/state/mod.rs`, `app/src/state/settings.rs`, `app/src/state/session.rs`

**Interfaces:**
- Produces:
  - `pub struct ViewToggles { pub show_offset: bool, pub show_length: bool, pub show_tag_number: bool, pub show_path: bool, pub integer_as_hex: bool, pub iso_dates: bool, pub raw_hex: bool }`. Defaults: offset true, length true, all others false. `fn view_options(&self) -> asn1_core::value::ViewOptions` maps the last three.
  - `pub struct Settings { pub theme: ThemePref, pub view: ViewToggles, pub recent: Vec<PathBuf> }` (serde, `#[serde(default)]`), with these functions:
    - `Settings::load(dir: &Path) -> Settings`: falls back to the default on a missing or corrupt file.
    - `save(&self, dir: &Path) -> std::io::Result<()>`: writes `settings.json` via a temp file and rename.
    - `push_recent(&mut self, p: PathBuf)`: deduplicates, puts the newest first and keeps at most 10.
  - `pub struct SessionTab { pub name: String, pub path: Option<PathBuf>, pub unsaved_b64: Option<String>, pub selected: Option<Vec<usize>> }` (serde)
  - `pub fn save_session(dir: &Path, tabs: &[SessionTab]) -> std::io::Result<()>`: writes `session.json` atomically.
  - `pub fn load_session(dir: &Path) -> Vec<SessionTab>`
  - The user OID file is `oids.user.json` in the same dir, via `OidRegistry::load_user`/`save_user`.

**Behaviour in the app:**
- Session autosave runs 2 s after the last change and on `eframe::App::on_exit`.
- At startup, each `SessionTab` is restored:
  - With `unsaved_b64`, the tab is restored from those bytes and marked dirty.
  - Otherwise, if `path` exists, the file is reloaded.
  - Otherwise the tab is dropped, with the toast `"{name}" is no longer at {path} and was not restored.`
- Command-line files open after the session restore.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn settings_roundtrip_and_recent_cap() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Settings::default();
    for i in 0..12 { s.push_recent(format!("/f{i}").into()); }
    s.push_recent("/f5".into());
    assert_eq!(s.recent.len(), 10); assert_eq!(s.recent[0], PathBuf::from("/f5"));
    s.save(d.path()).unwrap();
    assert_eq!(Settings::load(d.path()).recent, s.recent);
}
#[test] fn corrupt_settings_fall_back_to_default() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("settings.json"), "{nope").unwrap();
    assert!(Settings::load(d.path()).recent.is_empty());
}
#[test] fn session_roundtrip() {
    let d = tempfile::tempdir().unwrap();
    let tabs = vec![SessionTab { name: "x".into(), path: None, unsaved_b64: Some("MAMCAQE=".into()), selected: Some(vec![0, 0]) }];
    save_session(d.path(), &tabs).unwrap();
    assert_eq!(load_session(d.path())[0].unsaved_b64.as_deref(), Some("MAMCAQE="));
}
```

These go in `#[cfg(test)]` modules inside the state files. Then add a UI test to `app/tests/ui.rs`: `fn unsaved_tab_survives_restart()`. It builds a harness on a temp dir, opens bytes `30 03 02 01 01` with `app.open_bytes("t".into(), bytes, None)`, edits the INTEGER to `02` through `Document`, calls `app.save_session_now()`, then builds a second harness on the same dir and asserts that one tab exists, is dirty and holds bytes `30 03 02 01 02`.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**. `RustyApp` gains `pub fn open_bytes(&mut self, name: String, bytes: Vec<u8>, path: Option<PathBuf>)`, `pub fn open_path(&mut self, path: &Path)` and `pub fn save_session_now(&mut self)`. **Step 4: Confirm the tests pass.**
- [ ] **Step 5: Commit** `feat(app): persisted settings, recent files and session recovery`

---

### Task 14: Workbench tree view and opening files

**Files:**
- Create: `app/src/workbench/mod.rs`, `workbench/tab.rs`, `workbench/tree_view.rs`

**Interfaces:**
- Consumes: `Document`, `NodePath`, `ViewOptions`, `preview`, `search::find`, `SchemaSet::auto_label`, `icons::node`.
- Produces:
  - `pub enum TabView { Tree, Input }`
  - `pub struct DocTab { pub name: String, pub path: Option<PathBuf>, pub doc: Option<Document>, pub view: TabView, pub selected: Option<NodePath>, pub expanded: HashSet<NodePath>, pub labels: Option<Labels>, pub input_text: String, pub input_error: Option<String>, pub search: String, pub search_hits: Vec<NodeId>, pub search_index: usize }`. `doc` is `None` while the input text doesn't parse.
  - `pub fn default_expanded(tree: &Tree) -> HashSet<NodePath>`: every node at depth 0 or 1 that has children.
  - `pub fn visible_rows(tree: &Tree, expanded: &HashSet<NodePath>) -> Vec<NodeId>`: pre-order, descending only into expanded nodes.
  - `pub fn reveal(tree: &Tree, expanded: &mut HashSet<NodePath>, id: NodeId)`: expands every ancestor.
  - `pub fn show_tree(ui: &mut egui::Ui, tab: &mut DocTab, ctx: &ViewCtx)`, where `ViewCtx` bundles `&OidRegistry`, `&ViewToggles` and the icon access.

**Behaviour:**
- **Opening:**
  - "Open file…" uses `rfd::FileDialog`, with filters for all files and ASN.1/PKI types (`der cer crt pem p7b p7c p12 pfx csr req crl key pub txt`).
  - Drag-and-drop reads the dropped file bytes or path.
  - Command-line paths and "Samples" open too. Samples lists the 19 files in `assets/samples`, embedded with `include_bytes!`, by file name.
  - "Recent" lists `settings.recent`.
- **Decode failure:** the tab opens in `TabView::Input` with the error banner `This doesn't look like ASN.1: {detail}. Check the input format, or paste the data as hex.`
- **Rows** are rendered via `egui::ScrollArea::show_rows`, 22 pt high.
- **Each row shows:**
  - an indent of 16 pt per depth and a chevron when the node has children;
  - the node chip;
  - the `display_name`;
  - the field label from `labels` when present, in the secondary text colour;
  - the toggled columns (offset `@0x1A2`, length `len 30`, tag number `tag 0x30`, path);
  - the preview, truncated to the row width.
- **Interaction:** a click selects the node; a double-click toggles expansion. Arrow keys: Up/Down move the selection, Right expands, Left collapses or moves to the parent.
- **Toolbar above the tree:** search field (`search` icon; Enter goes to the next hit; the hit count shows as "3 of 12"), "Expand all" (`expand-all`, disabled when the tree has more than 5,000 nodes, with the tooltip "Too many elements to expand at once"), "Collapse all" (`collapse-all`), and view toggles behind a `filter` menu.
- **Auto-labelling** runs once on open; the matched type name shows as a chip in the toolbar ("Certificate"). A "Modules" picker forces another type (Task 18).

- [ ] **Step 1: Write failing tests** (unit tests in `tree_view.rs`, plus UI tests)

```rust
#[test] fn crl_default_expansion_is_small() {
    let raw = include_bytes!("../../../assets/samples/X509_CRL.crl");
    let b = asn1_core::input::decode_input(raw).unwrap().bytes;
    let t = asn1_core::parse::parse(&b).unwrap();
    assert!(visible_rows(&t, &default_expanded(&t)).len() <= 200);
}
#[test] fn reveal_expands_ancestors() {
    let b = asn1_core::input::decode_text("30 05 30 03 02 01 01").unwrap().bytes;
    let t = asn1_core::parse::parse(&b).unwrap();
    let mut e = HashSet::new(); reveal(&t, &mut e, 2);
    assert_eq!(visible_rows(&t, &e), vec![0, 1, 2]);
}
```

UI tests (`app/tests/ui.rs`):
- `opens_sample_and_shows_certificate`: `open_bytes` with `X509.cer`; then `get_by_label("SEQUENCE")` exists, and `get_by_label("Certificate")` exists (the label chip).
- `garbage_input_shows_error_banner`: `open_bytes` with `b"\x89PNG\r\n\x1a\n...."`; the banner text containing "This doesn't look like ASN.1" exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, and run a snapshot of the sample opened (`tree_certificate`) for a visual check.**
- [ ] **Step 5: Commit** `feat(app): workbench tree view with search, labels and file opening`

---

### Task 15: Hex view, selection sync and status bar

**Files:**
- Create: `app/src/workbench/hex_view.rs`; modify: `shell.rs` (status bar)

**Interfaces:**
- Consumes: `Tree::node_at`, `theme::tlv_tints`, `DocTab`.
- Produces:
  - `pub enum ByteRole { Tag, Length, Value, Outside }`
  - `pub fn byte_role(node: &Node, offset: usize) -> ByteRole`: tag bytes are `tag_bytes`; length bytes run from `tag_bytes.end` to `content_start`; value bytes run from `content_start` to `content_end`; the EOC of an indefinite node counts as `Length`.
  - `pub fn show_hex(ui: &mut egui::Ui, tab: &mut DocTab)`
  - `pub fn status_text(tab: &DocTab) -> String`: `offset 0x{:X} · header {} · content {} · depth {} · {format} · {total} bytes`, or `{format} · {total} bytes` when nothing is selected.

**Behaviour:**
- **Layout:** monospace rows of 16 bytes showing offset (8 hex digits), hex in two groups of 8 separated by an extra space, and ASCII. A thin divider separates the columns. Rows are virtualised with `show_rows`.
- **Selection:** the selected node's bytes get TLV background tints. Clicking a byte selects `node_at(offset)` and reveals it in the tree. Selecting in the tree scrolls the hex view so the node's first row is visible.
- **Layout split:** the tree is on the left and a right column holds the hex view on top and the details (Task 17) below, with a draggable splitter.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn roles() {
    let b = asn1_core::input::decode_text("30 03 02 01 2A").unwrap().bytes;
    let t = asn1_core::parse::parse(&b).unwrap();
    let int = t.node(1);
    assert_eq!([2, 3, 4].map(|o| byte_role(int, o)), [ByteRole::Tag, ByteRole::Length, ByteRole::Value]);
    assert_eq!(byte_role(int, 0), ByteRole::Outside);
}
```

UI test `clicking_tree_row_updates_status`: open `30 03 02 01 2A`, click the row labelled "INTEGER", and assert that a label containing `offset 0x2 · header 2 · content 1 · depth 1` exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, plus a snapshot (`hex_selection`)**.
- [ ] **Step 5: Commit** `feat(app): colour-coded hex view synced with tree and status bar`

---

### Task 16: Input text panel

**Files:**
- Create: `app/src/workbench/input_panel.rs`

**Interfaces:**
- Consumes: `input::decode_text`, `Document::from_bytes`, `DocTab`.
- Produces: `pub fn show_input(ui: &mut egui::Ui, tab: &mut DocTab, now: f64)` and `pub fn apply_input(tab: &mut DocTab)`.

**Behaviour:**
- **Tabs:** a segmented control at the top of each document switches between "Structure" (`TabView::Tree`) and "Input text" (`TabView::Input`).
- **Editor:** a multiline monospace editor. Re-parsing runs 300 ms after the last keystroke.
  - On success, replace `tab.doc` (keeping `expanded`/`selected` where the paths still exist) and clear `input_error`.
  - On failure, keep the last good `doc` and set `input_error`, shown in crimson under the editor.
- **"Paste text"** in the empty state creates a new tab named "Pasted text" in Input view, focused.
- **Live re-parse** clears the undo history: input is the source in this mode.

- [ ] **Step 1: Write failing tests** (unit)

```rust
#[test] fn apply_input_parses_and_keeps_last_good_doc() {
    let mut tab = DocTab::new_input("t");
    tab.input_text = "MAMCAQE=".into(); apply_input(&mut tab);
    assert_eq!(tab.doc.as_ref().unwrap().bytes(), &[0x30, 3, 2, 1, 1]);
    tab.input_text = "%%".into(); apply_input(&mut tab);
    assert!(tab.input_error.is_some());
    assert_eq!(tab.doc.as_ref().unwrap().bytes(), &[0x30, 3, 2, 1, 1]);
}
```

(`DocTab::new_input(name: &str) -> DocTab` is added here.)
- [ ] **Step 2: Confirm the test fails.** Then **Step 3: Implement**, **Step 4: confirm it passes**.
- [ ] **Step 5: Commit** `feat(app): input text panel with live re-parse`

---

### Task 17: Node details, value editors, structural edits and saving

**Files:**
- Create: `app/src/workbench/details.rs`, `app/src/workbench/editors.rs`

**Interfaces:**
- Consumes: `Document` (all edit methods), `encode::{ValueInput, encode_value, value_input_for, encode_tlv}`, `convert::{encode_as, BinaryFormat}`, `rfd`.
- Produces:
  - `pub fn show_details(ui: &mut egui::Ui, tab: &mut DocTab, app_clip: &mut Option<Vec<u8>>, ctx: &ViewCtx)`
  - `pub enum EditorState`: one variant per `ValueInput` kind, holding the widget state and the last validation error.
  - `pub fn editor_for(node: &Node, content: &[u8]) -> EditorState`
  - `pub fn commit(state: &EditorState) -> Result<Vec<u8>, String>`
  - `pub fn save_tab(tab: &mut DocTab, path: &Path, format: SaveFormat) -> std::io::Result<()>`, where `pub enum SaveFormat { Der, Pem(String), Hex }`

**Details panel** (lower right):
- The header shows the node chip, `display_name`, the label path and `Tag 0x30  Len 30  Offset 0x00A3`.
- Below it is the typed editor for primitives:
  - INTEGER: text field accepting decimal or `0x` hex.
  - BOOLEAN: switch.
  - OID: text field with a live name lookup underneath, and a search popup from `OidRegistry::search`.
  - Times: date and time fields, UTC.
  - Strings: text field, with a string-type selector for retagging.
  - BIT STRING: unused-bits spinner plus a hex field.
  - Anything else: a hex editor (`Raw`).
- The validation error appears inline under the field in crimson, and "Apply" is disabled while it's invalid. "Apply" calls `set_content`, and "Revert" resets the editor.

**Context menu on tree rows** (icon names in brackets):
- Expand/Collapse subtree.
- Copy as hex.
- Copy as Base64.
- Copy element (`copy`): internal clipboard plus hex text.
- Cut (`cut`).
- Paste before / Paste after / Paste as last child (`paste`). These accept the internal clipboard, or system-clipboard text decoded by `decode_text`.
- Add element… (`add-child`). An inline form with a tag picker (class, number and constructed for a custom tag, or a common-types list) plus a value editor. It builds bytes with `encode_tlv` and offers Insert before / after / as last child.
- Delete (`delete`).
- Parse as ASN.1 (`parse-nested`). For a non-encapsulated OCTET/BIT STRING, this opens the content in a new tab named `{tab} › {label or display_name}`.
- Save element as… (`save-as`).
- View hashes (`hash`): opens Hashes for this node (Task 18).

**Edits and saving:**
- Edit errors (`EditError`) show as a toast.
- Undo/redo use the `undo`/`redo` toolbar buttons and ⌘Z/⇧⌘Z (Ctrl on other OSes).
- "Save" writes the original format: the decoded input format, with the PEM label kept when there was exactly one. Multi-block PEM saves as concatenated blocks only if the roots line up with the labels; otherwise Save behaves like Save As.
- "Save As…" offers DER, PEM (with a label field, defaulting to the original label or `DATA`) and hex.
- After a successful save: `mark_saved`, `push_recent`, then the toast `Saved {name}`.
- Closing a dirty tab shows an inline dialog: "Save changes to {name}?" with [Save] [Don't save] [Cancel].

- [ ] **Step 1: Write failing tests**

Unit tests in `editors.rs`:

```rust
#[test] fn integer_editor_commits_and_validates() {
    let node_bytes = asn1_core::input::decode_text("02 01 2A").unwrap().bytes;
    let t = asn1_core::parse::parse(&node_bytes).unwrap();
    let mut st = editor_for(t.node(0), &node_bytes[2..]);
    if let EditorState::Integer { text, .. } = &mut st { *text = "0x0100".into() } else { panic!() }
    assert_eq!(commit(&st).unwrap(), vec![0x01, 0x00]);
    if let EditorState::Integer { text, .. } = &mut st { *text = "12a".into() }
    assert!(commit(&st).is_err());
}
#[test] fn save_pem_keeps_label() {
    let d = tempfile::tempdir().unwrap(); let p = d.path().join("x.pem");
    let mut tab = DocTab::from_bytes("x", vec![0x30, 3, 2, 1, 1], None);
    save_tab(&mut tab, &p, SaveFormat::Pem("CERTIFICATE".into())).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n");
    assert!(!tab.doc.as_ref().unwrap().is_dirty());
}
```

(`DocTab::from_bytes(name: &str, bytes: Vec<u8>, path: Option<PathBuf>) -> DocTab` is added here if Task 14 didn't already.)

UI test `edit_integer_via_details`: open `30 03 02 01 01`, click "INTEGER", type `2` into the editor (cleared first), click "Apply", and assert that the document bytes are `30 03 02 01 02` and the tab shows the dirty mark.
UI test `closing_dirty_tab_asks_to_save`: after an edit, click the tab's close button and assert that the "Save changes to" text exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, plus a snapshot (`details_editor`)**.
- [ ] **Step 5: Commit** `feat(app): typed value editors, structural edits, clipboard and saving`

---

### Task 18: Tools: dump, converter, hashes, OID dictionary, modules, compare

**Files:**
- Create: `app/src/tools/mod.rs`, `tools/dump_view.rs`, `tools/converter.rs`, `tools/hashes.rs`, `tools/oid_editor.rs`, `tools/modules.rs`, `tools/compare.rs`

**Interfaces:**
- Consumes: `dump_openssl`, `dump_certutil`, `convert::*`, `hash::*`, `OidRegistry` (user CRUD plus `save_user`), `SchemaSet` (`modules`, `match_type`), `diff::diff`, `RustyApp::open_bytes`.
- Produces: `pub fn show_tool(ui: &mut egui::Ui, app: &mut RustyApp, kind: ToolKind)`. The Tools screen's left list has an icon per tool: `text-dump`, `convert`, `hash`, `oid-dictionary`, `schema-modules`, `compare`.

**Behaviour:**
- **Text dump:** applies to the active tab. A format switch offers "OpenSSL" and "certutil". Shown in a read-only monospace view, with "Copy" and "Save as…" (`.txt`).
- **Converter:** input on the left and output on the right, each with a format selector (`BinaryFormat`; the PEM label field shows only for PEM, and the text encoding selector only for Text). It converts live. "Open in workbench" opens the decoded bytes as a new tab named "Converted". The error text shows under the input.
- **Hashes:** for the selected node of the active tab, a table with rows for each `HashAlg` and columns "Whole element" and "Value only", with a copy button per cell. Without a selection, the empty state reads "Select an element in the workbench to see its hashes."
- **OID dictionary:** a search field and a table (OID, name, source badge "built-in"/"yours"). "Add OID" opens an inline row. Editing and deleting are allowed for user entries only. Changes save to `oids.user.json` immediately, and open tabs refresh their previews.
- **Modules:** module list → types list → a read-only field tree (name, type, OPTIONAL/DEFAULT). "Apply to selection" runs `match_type` on the active tab's selected node. On success, the labels are replaced; on failure, the toast reads `This element doesn't match {Type}.`
- **Compare:** two dropdowns of open tabs, then side-by-side virtualised rows from `diff`. Tints: Changed is brass, OnlyLeft is crimson and OnlyRight is verdigris, each at low alpha. The summary reads "{n} differences".

- [ ] **Step 1: Write failing UI tests**
- `converter_hex_to_pem`: open the Converter, set the input to `30 03 02 01 01` with format Hex and the output format to PEM with label `TEST`, and assert that the output contains `MAMCAQE=`.
- `oid_user_entry_persists`: add `1.2.3.4` named "my test oid" via the dictionary, then build a fresh harness on the same config dir and assert that `OidRegistry::name("1.2.3.4") == Some("my test oid")`.
- `compare_shows_difference_count`: open two tabs (`30 03 02 01 01` and `30 03 02 01 02`), select both in Compare, and assert that the label "1 difference" exists. Use the singular for 1.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, plus snapshots `tool_converter` and `tool_compare`**.
- [ ] **Step 5: Commit** `feat(app): dump, converter, hashes, OID dictionary, modules and compare tools`

---

### Task 19: Command palette, shortcuts, settings screen, About

**Files:**
- Create: `app/src/commands.rs`, `app/src/about.rs`; modify: `shell.rs`, `app.rs`

**Interfaces:**
- Produces:
  - `pub struct Command { pub id: &'static str, pub label: &'static str, pub icon: &'static str, pub shortcut: Option<egui::KeyboardShortcut> }`
  - `pub fn all() -> &'static [Command]`
  - `pub fn filter(query: &str) -> Vec<&'static Command>`: case-insensitive subsequence match. Ranking puts prefix-of-label matches first, then word-start matches, then the rest; ties keep registry order.
  - `pub fn run(app: &mut RustyApp, id: &str)`

**Commands and shortcuts** (⌘ on macOS, Ctrl elsewhere, via `egui::Modifiers::COMMAND`):

| Command | Shortcut |
|---|---|
| Open file | ⌘O |
| Save | ⌘S |
| Save as | ⇧⌘S |
| Close tab | ⌘W |
| Undo | ⌘Z |
| Redo | ⇧⌘Z |
| Find | ⌘F |
| Command palette | ⌘K |
| Paste text as new document | ⇧⌘V |
| Toggle theme | – |
| Expand all | – |
| Collapse all | – |
| Text dump | – |
| Converter | – |
| Hashes | – |
| OID dictionary | – |
| Modules | – |
| Compare | – |
| Settings | – |
| About | – |

**Palette:** a centred overlay 560 pt wide with a search field and up to 8 results showing icon, label and shortcut hint. Enter runs the highlighted result and Esc closes it.

**Settings screen:** theme (System/Light/Dark) and the view toggles from `ViewToggles`. Changes apply immediately and save.

**About screen:** the app icon at 96 pt, "Rusty ASN.1", the version (`env!("CARGO_PKG_VERSION")`) and the licences list, rendered from an `include_str!` of `NOTICE.md`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn filter_ranks_prefix_first() {
    let r = filter("sa");
    assert_eq!(r[0].label, "Save"); assert_eq!(r[1].label, "Save as");
}
#[test] fn filter_subsequence() { assert!(filter("cmpr").iter().any(|c| c.label == "Compare")); }
```

UI test `palette_opens_with_shortcut`: press ⌘K (`egui::Modifiers::COMMAND` + `Key::K`) and assert that the "Type a command" hint exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**.
- [ ] **Step 5: Commit** `feat(app): command palette, keyboard shortcuts, settings and About`

---

### Task 20: Milestone verification

**Files:**
- Create: `README.md` (build/run instructions, features, screenshot from the snapshots, attribution pointer to `NOTICE.md`)

- [ ] **Step 1: Run the full test suite.** Run: `cargo test --workspace`. Expected: all pass, including `no_c_deps`.
- [ ] **Step 2: Run clippy.** Run: `cargo clippy --workspace --all-targets -- -D warnings`. Expected: no warnings.
- [ ] **Step 3: Release build and timing check.** Run: `cargo build --release -p rusty-asn1 && time target/release/rusty-asn1 assets/samples/X509_CRL.crl`. Expected: the window shows the CRL tree within about 1 s, and scrolling the tree and hex view is smooth. Close the window manually.
- [ ] **Step 4: Manual smoke pass.** Use `run` to launch the app and walk through this checklist, recording any failure as a fix commit:
  1. Open each sample.
  2. Paste a PEM certificate into "Input text".
  3. Edit a certificate extension value and confirm that the lengths update (the hex view and the parent `len` values change).
  4. Undo, then redo.
  5. Save as PEM and reopen the file.
  6. Compare the edited and original versions.
  7. Add a user OID.
  8. Toggle the theme.
  9. Quit with an unsaved tab, relaunch, and confirm the tab is restored.
- [ ] **Step 5: Write `README.md` and commit** `docs: README for milestone 1`
