# Rusty ASN.1

A desktop workbench for viewing, editing and converting ASN.1 (BER/DER) data, written in Rust with egui.

![The certificate tree with the hex view and details pane](app/tests/snapshots/tree_certificate.png)

The design deck for the interface is in [`docs/design/ui-ux/`](docs/design/ui-ux/README.md).

## Features (milestone 1)

**Workbench**
- A tree of every element with offset, length, tag and decoded value, next to a colour-coded hex view. Clicking a byte selects its element.
- Search by text or dotted OID, expand and collapse, and tree-view toggles in Settings.
- Known OIDs are named from a built-in dictionary. Bundled ASN.1 modules (PKCS, X.509 and others) label fields such as `tbsCertificate` and `serialNumber`.
- Several documents in tabs. Files up to 16 MiB open; larger ones are refused with a message.

**Input formats**
- DER and BER files, PEM (one or several blocks), Base64 and hex text.
- Open a file, drop it on the window, pass it on the command line, or paste text into the Input text view.
- Damaged data still opens as far as it can be read, and the problem is marked on the element.

**Editing and saving**
- Add, edit, delete, cut, copy and paste elements. Typed editors cover integers, booleans, OIDs, strings, times, bit strings and raw hex. Parent lengths and the hex view update as you edit.
- Undo and redo for every change.
- Save in the format the file was read in, or Save as DER, PEM, hex or Base64. Files are written atomically.

**Tools**
- Text dump, converter between binary formats, hashes (MD5, SHA-1, SHA-2) of an element, OID dictionary with your own names, module browser, and a compare view for two documents.

**Command palette and shortcuts**

| Action | Shortcut |
|--------|----------|
| Open file | Cmd/Ctrl+O |
| Save | Cmd/Ctrl+S |
| Save as | Cmd/Ctrl+Shift+S |
| Close tab | Cmd/Ctrl+W |
| Undo / Redo | Cmd/Ctrl+Z / Cmd/Ctrl+Shift+Z |
| Find | Cmd/Ctrl+F |
| Command palette | Cmd/Ctrl+K |
| Paste text as new document | Cmd/Ctrl+Shift+V |

**Settings and session recovery**
- Light, dark or system theme, and the tree-view toggles. Settings are saved as you change them.
- Open tabs, including unsaved edits, are restored the next time the app starts.

**Privacy**
- Private keys are never written to the session file: a tab holding one is not restored.
- Files in the settings folder are readable by the owner only.

## Build and run

Requirements: a Rust toolchain that supports edition 2024 (developed with rustc 1.100). No C compiler or system libraries beyond what your platform's GUI needs.

```
cargo run --release -p rusty-asn1 -- [file]
```

The optional `file` opens in a tab at start-up.

## Test

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

`milestone_smoke` in `app/tests/smoke.rs` walks through the main workflows end to end. Screenshot tests compare against the images in `app/tests/snapshots/`.

## No OpenSSL, no C crypto

All hashing and encoding comes from pure-Rust crates. The test `workspace_has_no_c_crypto_dependencies` (`crates/asn1-core/tests/no_c_deps.rs`) fails if `openssl-sys`, `ring` or `aws-lc` appears in the dependency tree.

## Project layout

- `crates/asn1-core`: parser, tree model, encoder, editing, value decoding, OID registry, schema modules, dumps and converters. No GUI code.
- `app`: the egui application (package `rusty-asn1`, library `rusty_asn1`).
- `assets`: OID list, ASN.1 modules, sample files, fonts and icons.
- `tools`: scripts that build the data in `assets/`.
- `docs`: the design spec and the interface design deck.

## Roadmap

- Milestone 2: certificates, keys, requests and revocation lists, certificate chains, and path validation.
- Milestone 3: workspace management.

## Attribution

Bundled data and fonts come from other projects. See [NOTICE.md](NOTICE.md) for each source and its licence.

## Licence

Rusty ASN.1 is released under the MIT licence. See [LICENSE](LICENSE). Bundled data and fonts keep their own licences, listed in [NOTICE.md](NOTICE.md).
