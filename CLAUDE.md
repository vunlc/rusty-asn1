# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Rusty ASN.1 is a desktop ASN.1 (BER/DER) workbench, certificate viewer, RFC 5280 path validator and XCA-style certificate workspace, written in Rust with egui 0.38. The README describes every feature and its known limitations; the design spec is `docs/superpowers/specs/2026-12-19-rusty-asn1-design.md`, and each milestone's plan and rulings (decisions made during implementation) are in `docs/superpowers/plans/`.

## Commands

```sh
cargo run --release -p rusty-asn1 -- [file]          # run the app, optionally opening a file
cargo test --workspace                               # everything (~1,060 tests; RSA 4096 generation is #[ignore])
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check                              # run last; must be clean
cargo test -p rusty-asn1 --test ui some_test_name    # one test in an app integration-test file
cargo test -p asn1-core parse::tests::               # unit tests in one module
cargo test -p pki-core --test pkits                  # NIST PKITS validator suite
cargo test -p pki-core --test openssl_crosscheck     # vs `openssl verify` (skips without OpenSSL 3.4+)
cargo test -p pki-core --test openssl_m3             # OpenSSL reads what a workspace writes (same skip)
tools/build_macos_app.sh [--universal] [--out DIR]   # target/bundle/macos/Rusty ASN.1.app, ad-hoc signed
```

Screenshot tests (egui_kittest, `app/tests/snapshots/*.png`): `UPDATE_SNAPSHOTS=1 cargo test -p rusty-asn1` regenerates them. Look at the `.new.png` of a failing snapshot before accepting it, and delete the `*.diff.png`, `*.new.png` and `*.old.png` leftovers afterwards (`find app/tests/snapshots \( -name '*.diff.png' -o -name '*.new.png' -o -name '*.old.png' \) -delete`; a bare zsh glob aborts when one pattern matches nothing). Any change to shared chrome (sidebar, status bar, tab bar) changes nearly every snapshot.

Don't run `tools/gen_pki_fixtures.sh` unless you mean to replace every fixture key: it changes all fingerprints and signatures, and the snapshot, serial and fingerprint tests then fail. `tools/gen_assets.py` is the source of every SVG in `assets/`; edit the script, not the SVGs.

## Architecture

Three workspace crates; the two libraries have no GUI code.

- **`crates/asn1-core`**: `parse` builds a flat `Tree` of `Node`s (byte ranges, tag, children, `error`) from bytes. Damaged data still parses: a bad element becomes a node with `error: Some(..)` and the rest of its parent is swallowed. `Document` owns the bytes and tree; edits re-encode only the edited node and its ancestors' length headers, so untouched bytes, including BER and non-minimal encodings, stay identical (opening and saving unchanged data must give back the same bytes). Also: input sniffing and decoding (DER, PEM, Base64, hex; 16 MiB cap, `MAX_INPUT_BYTES`), the value encoders behind the typed editors, the OID registry (`assets/data/oids.txt`), an ASN.1 module lexer, parser and matcher (`schema/`) that labels fields from `assets/asn1-modules`, dumps, conversion and diff.
- **`crates/pki-core`**: certificates, CRLs, CSRs, OCSP, signature verification over the *original* TBS bytes, chain building (`build`) and the validator (`validate/`: path, names, policy, revocation). Since M3 it also generates and imports keys (`key`, `privkey`, `pbe`, `pkcs12`, `pkcs7`), creates and signs certificates, CSRs and CRLs (`create`, `spec/` for subject, extensions and templates), and stores workspaces (`workspace/`: scan, meta (`workspace.json`), file ops). The outside world comes in through traits: `trust::RootsProvider` (OS store vs `FixedRoots`), `fetch::Fetcher` (http-only `ureq` vs `OfflineFetcher`), `store::CertSource`. Functions that need the time take `now: DateTime<Utc>`; never call `Utc::now()` in pki-core.
- **`app`** (package `rusty-asn1`, lib `rusty_asn1`): one `RustyApp` (`app.rs`) holds all state: `tabs: Vec<DocTab>`, `screen: Screen`, `pki: PkiState`, `ws: WsState` (open workspace), `tools`, `settings`, `toasts`, and `clock: Option<DateTime>` (`app.now()`). Each frame `shell::show` draws the sidebar, status bar and, on the Workbench, the tab bar, then dispatches `app.screen` to a module: `workbench/` (tree, hex, details/editors, input text, open/save, undo), `pki/` (Certificate view, Certificates screen, Validate), `workspace/` (Keys, Requests, CRLs, Templates, new-item forms, import/export), `tools/`, `settings_view`, `about`, plus `commands.rs` (command palette and shortcuts). Views collect user intent as action values (e.g. `NodeAction`) that are applied after drawing; actions name elements by path, so once one edits the document the rest of that frame's actions are stale and dropped.
- Background work (key generation, validation, fetches) goes through `pki::spawn` with a `JobRunner`: `Threaded` in the app, `Inline` in tests, so results are ready immediately.
- Persistence: `state/` holds settings and the session (open tabs, including unsaved edits, as base64). Config files go through `state::write_atomic` (dir 0700, files 0600); user-chosen exports go through `workbench::save::write_file_atomic`.

## Rules that span the code

- **Pure Rust crypto only.** No OpenSSL, `ring`, `aws-lc`, `rustls`, `native-tls`; `crates/asn1-core/tests/no_c_deps.rs` enforces it. Dependencies are pinned with exact versions in the root `[workspace.dependencies]`; add new ones there.
- **Fail closed.** Never report a certificate as valid when it isn't: unsupported features give "Can't be fully checked", never Valid. Every certificate, CSR and CRL that is created is re-parsed and its signature verified before anything is written.
- **Private keys** are never written to `session.json`, `settings.json`, `workspace.json`, toasts, logs or reports; a workbench tab holding one is not restored. Key bytes and passwords live in `zeroize::Zeroizing`. Workspace keys are unencrypted PKCS#8 PEM with mode 0600 (by design).
- **Text escaping.** Text from files (names, CNs, friendly names, file names) is shown through `pki_core::escape_text` exactly once. pki-core *message* strings are already display-ready and shown as they are. User-typed text is shown as typed.
- **Copy.** English, sentence case, from the user's point of view; errors say what happened and what to do; full sentences end with a period. A malformed node's `error` is a whole sentence shown on its own, while `ParseError.message` (whole-file failure) is a lowercase fragment the app puts inside its own sentence. Times are UTC, shown as `%Y-%m-%d %H:%M:%S UTC`.
- **Network** only on an explicit user action (Fetch online…), `http://` only.
- **Revocation modes.** The app treats a certificate no CRL or OCSP answer covers as "Not checked" (not a failure); the test suites run the validator in a stricter mode in which a missing CRL, or one without a next update date, is a failure. The app doesn't offer that mode.
- **Look.** "Patina" palette (`theme.rs`, `assets/README.md`), Inter for UI, JetBrains Mono for hex, serials, fingerprints and file names. Keep the current layout; the mockups were in the old design deck, which has been removed.
- All assets are embedded with `include_bytes!`/`include_str!`.

## App tests

- Integration tests in `app/tests/` drive the real UI through egui_kittest: `Harness::builder().with_size(vec2(1280., 800.)).build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, temp_dir))`. Helpers are in `app/tests/common/mod.rs` (`harness`, `light`, `with_workspace`, `add_key`, `with_ca_and_leaf`, `t(date)` for `app.clock`, `click_sidebar`). The minimum window is 960×600; test cramped layouts there.
- `new_for_test` gives a temp config dir, fake clipboard and hider, `FixedRoots` (no OS trust store), `OfflineFetcher` and `JobRunner::Inline`. Tests never touch the network (except `127.0.0.1` listeners they start), file dialogs or the real config dir, and set `app.clock` when time matters. Code that needs a path from a dialog has an `…_at(app, path)` variant that tests call.
- `get_by_label` panics if two widgets share a label (e.g. "Dark" in the sidebar switch and on Settings); use `get_all_by_label` and pick by `rect()`. Double-clicks need `with_step_dt(1.0 / 60.0)`.
- `app/tests/smoke.rs` has an end-to-end walk-through per milestone.

## egui notes

- A child created with `allocate_ui` inside `horizontal_top` inherits the left-to-right layout; use `allocate_ui_with_layout(size, Layout::top_down(Align::Min), …)` for a column.
- Only `Label` shows its full text as a tooltip when truncated; a truncated `Button` needs a manual `on_hover_text`.
