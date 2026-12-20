# Milestone 3: Workspace Management Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Manage keys, certificate requests, certificates, CRLs and templates in a workspace folder the way XCA does: generate and import keys, create and sign CSRs, create self-signed and CA-signed certificates (from scratch or from a CSR, with templates), renew, revoke, generate CRLs, and import/export PEM, DER, PKCS#7, PKCS#8 and PKCS#12. This is spec section B minus what M2 already delivered (viewing, detail views, chain validation).

**Architecture:** All PKI work stays in the GUI-free `crates/pki-core`. New modules add DER/PEM writing, private keys (RustCrypto generation and signing), password-based encryption (PBES2 via `pkcs5`, our own PKCS#12 KDF/PBE), subject/extension specs and templates, certificate/CSR/CRL creation, PKCS#12/PKCS#7 I/O, an import classifier and the `Workspace` (folder + `workspace.json`). M3 **reuses** M2's parsers and checks instead of duplicating them: `Certificate`/`Crl`/`Csr::from_der` re-read everything we create, `sig::verify` self-checks every signature before a file is written, `source::extract` classifies certificates/CRLs/CSRs/PKCS#7 found in files, `Spki` (+ `describe`, `key_sha1`, `sha256`) identifies keys and links them to certificates, `Name` (+ `matches`, `display`, `der`) gives exact issuer bytes, the `ext.rs` accessors verify our extension encodings in tests, `RevocationReason`, `time::display`, `colon_hex`, `escape_text`/`sanitize_text` for anything shown, `store::{CertPool, TrustAnchors}` to feed the workspace into the unchanged M2 validator, and the app's `detail::show_item`, `cert_list`, `JobRunner`/`Job`, `write_file_atomic` and `state::write_atomic`. The app gets a workspace switcher, Keys/Requests/CRLs/Templates screens, a New certificate/request side panel (mockup 25), workspace certificates on the Certificates screen, "Workspace CAs" on the Validate screen and "Re-sign with workspace key…".

**Tech Stack:** Rust 2024; existing workspace (eframe/egui 0.38, egui_kittest, asn1-core, pki-core, RustCrypto 0.14/0.17/0.10 line). New pinned crates: getrandom 0.4.4 (`sys_rng`), pkcs8 0.11.0, pkcs5 0.8.1, hmac 0.13.0, aes 0.9.4, cbc 0.2.1, des 0.9.0, rc2 0.9.0, zeroize 1.9.2; feature additions on existing pins (p256/p384/p521/k256/ecdsa `pkcs8`; ed25519-dalek `digest`, `rand_core`, `pkcs8`, `zeroize`). pki-core also starts using the workspace's md-5, base64ct, serde, serde_json. Test-time only: the `openssl` CLI (3.4 or later).

**Spec:** `docs/superpowers/specs/2026-12-19-rusty-asn1-design.md` (approved), section B, "Settled after review", "Decided by the user", "Builder's calls", GUI layout. Visual design: `docs/design/ui-ux/mockups/24-m3-keys-light.png` (Keys screen, sidebar with workspace switcher, one-time notice, status bar) and `25-m3-new-cert-light.png` (New certificate side panel). Earlier decisions: `docs/superpowers/plans/2026-12-19-m1-asn1-workbench-rulings.md`, `docs/superpowers/plans/2026-12-19-m2-certificates-validation-rulings.md`. Format and conventions follow `docs/superpowers/plans/2026-12-19-m2-certificates-validation.md`.

## Scope rulings (builder's calls made for this plan)

- **Crates verified together.** In a copy of the workspace at HEAD f2370c7, the set in Global Constraints builds, passes `clippy -D warnings`, adds no duplicate RustCrypto crate (`cargo tree -d --target all` lists only the existing GUI-side duplicates), and `no_c_deps` passes. New transitive crates (all pure Rust, MIT OR Apache-2.0): aead, aes, aes-gcm, block-padding, cbc, cipher, ctr, des, ghash, inout, pbkdf2, pkcs5, polyval, rc2, salsa20, scrypt, universal-hash. Version skew is resolved by staying on the line already locked: rand_core 0.10.1 (through getrandom 0.4.4 `SysRng`), digest 0.11, cipher 0.5, elliptic-curve 0.14.3. API facts found while verifying (use them, they are not obvious): `rsa::RsaPrivateKey` is a **deprecated** alias, so use `rsa::PrivateKey` (clippy `-D warnings` fails otherwise); `ecdsa::SigningKey::random` and `SecretKey::random` are deprecated, so use `elliptic_curve::Generate::try_generate_from_rng(&mut getrandom::SysRng)` (re-exported as `p256::elliptic_curve::Generate`); ed25519-dalek's `Generate` impl needs its `digest` + `rand_core` features; `rsa::PrivateKey::new(&mut SysRng, bits)` takes a `TryCryptoRng` directly; ECDSA with a chosen hash is `signature::hazmat::PrehashSigner::sign_prehash(&SigningKey::from(&secret), &digest)`; cbc with RC2 needs `cipher::InnerIvInit::inner_iv_slice_init(rc2::Rc2::new_with_eff_key_len(key, bits), iv)`; `pkcs5::pbes2::Parameters` exposes its KDF parameters before decryption; `pkcs5` refuses PBES1 entirely, so PKCS#12 PBE is ours.
- **PKCS#12 is our own code**, not `pkcs12 0.2.0-rc.0` (a release candidate, types only, strict DER) nor `p12-keystore` (a second ASN.1 stack, M2 scope ruling). Real files need what neither gives: Windows/legacy encryption (the bundled `PKCS12.pfx`, password `test`, uses pbeWithSHA1And3-KeyTripleDES-CBC for the key and pbeWithSHA1And40BitRC2-CBC for certificates, SHA-1 MAC), and BER indefinite lengths (Windows and Java exports). We read with `ber::to_der` + our `DerReader`, and use `pkcs5` (PBES2), `hmac`, `des`, `rc2`, `aes`, `cbc` for the crypto.
- **Read support:** PBES2 (PBKDF2 with HMAC-SHA1/SHA-2, scrypt; AES-CBC, DES-EDE3-CBC), PKCS#12 PBE with 3-key and 2-key 3DES, RC2-128 and RC2-40, MACs with SHA-1/SHA-224/256/384/512, PKCS#12 without a MAC (with a notice), unencrypted bags, OpenSSL "traditional" encrypted PEM (`DEK-Info`: AES-128/192/256-CBC, DES-EDE3-CBC). Refused with a named reason: RC4 PBEs, PBMAC1 (RFC 9579), anything else.
- **Write support:** encrypted PKCS#8 and PKCS#12 use PBES2 (PBKDF2-HMAC-SHA256, 600,000 iterations, AES-256-CBC) and an HMAC-SHA256 MAC with 600,000 PKCS#12-KDF iterations, so the MAC is not the cheap way to guess the password. A "Compatible with older systems" PKCS#12 option (XCA's "PKCS #12 legacy") uses PBE-SHA1-3DES for key and certificates and a SHA-1 MAC with 2048 iterations; we never write RC2.
- **Keys:** generation and signing for RSA 2048/3072/4096 (PKCS#1 v1.5), EC P-256, P-384, P-521, secp256k1 (ECDSA) and Ed25519. DSA, brainpool, Ed448, X25519/X448 private keys can be imported and listed as "verify only" (spec B Keys); they never sign. New and imported keys are written as **unencrypted PKCS#8 PEM** (`PRIVATE KEY`), mode 0600; verify-only keys keep their decrypted DER under the original label. An encrypted key found in `keys/` stays encrypted on disk and can be unlocked for the session (never written decrypted unless the user chooses Import).
- **Hashes offered:** SHA-256, SHA-384, SHA-512 (default by key: SHA-256 for RSA, P-256, secp256k1; SHA-384 for P-384; SHA-512 for P-521; none for Ed25519). SHA-1 is not offered for anything we sign.
- **Serial numbers:** random, 16 bytes with `bytes[0] = (bytes[0] & 0x7F) | 0x40` (positive, minimal, 126 bits of entropy, as RFC 5280 and the CA/Browser Forum ask), editable as hex. The spec's "CA serial counters" become a per-CA CRL-number counter plus a duplicate-serial check against every certificate the CA issued in the workspace.
- **Templates** are JSON files in `templates/` (`{"format":"rusty-asn1-template/1", …}`), not PEM: a template isn't a PKI object. Built-ins (CA, TLS server, TLS client) are values adapted from XCA's `misc/CA.xca`, `TLS_server.xca`, `TLS_client.xca` (decoded: see Task 4), minus Netscape extensions (spec non-goal); they are read-only and can be duplicated. "Apply subject" replaces the subject rows when the template has any; "Apply extensions" replaces extensions **and validity** (as XCA's `extensionsFromTemplate` does); "Apply all" does both.
- **Workspace identity of items** is the SHA-256 of the object (certificate/CSR/CRL DER; for keys, the SPKI DER when known, else the file's bytes). `workspace.json` metadata is keyed by it, so renaming a file outside the app keeps its name and comment. A CA's state (CRL number, revocations) is keyed by SHA-256(subject DER ‖ SPKI DER), so a renewed CA (same name, same key) keeps it.
- **Metadata for missing files** is dropped from memory with a notice (spec "Settled after review"); `workspace.json` is rewritten only at the next metadata change, so a file put back before then keeps its metadata.
- **Writes never overwrite.** New files are created with `create_new` under a slug of the item's name (`api.example.test.pem`, then `api.example.test-2.pem`); keys 0600, `keys/` 0700. Deleting needs a confirmation and is permanent (no undo toast: a deleted key is meant to be gone); a file holding several objects is never deleted for one of them.
- **Trust:** the Validate screen gains "Workspace CAs": workspace certificates marked trusted. A self-signed CA created in the app is marked trusted (the user made it); imported certificates are not. Workspace certificates and CRLs are offered to every validation first (spec C chain-building order). The validator itself is unchanged.
- **CA checks when signing (fail closed, mirroring the validator):** a CA signer must have basicConstraints cA TRUE, its key usage (when present) must include keyCertSign (certificates) or cRLSign (CRLs), and its key must match its certificate. A CSR must verify before it is signed.
- **Name constraints editor:** DNS, IP, email and URI subtrees. Directory names are displayed (M2) but not edited (no DN text syntax to get wrong).
- **Re-sign with workspace key…** keeps the edited TBS bytes exactly and refuses when the TBS signature field doesn't match the chosen key (it never edits the TBS for the user).
- **Parked items folded in:** M2 F-i (a workspace file in which nothing can be read gets a file-level notice instead of being skipped silently, Task 7) and M2 N5 (the Certificates screen keys selection by fingerprint and re-resolves it after every list change, Task 13). Other parked items are untouched.

## Global Constraints

- Pure Rust only (user decision): "No OpenSSL, no C crypto libraries … All cryptography comes from pure-Rust crates (RustCrypto). No `ring` or `aws-lc-rs`." `crates/asn1-core/tests/no_c_deps.rs` must keep passing; its ban list needs no change. No openssl, ring, rustls, native-tls or C crypto crate may appear.
- Exact versions. Root `[workspace.dependencies]` (Task 1 adds them all; each crate's `Cargo.toml` adds a dependency in the task that first uses it, so no unused-dependency allowance is needed):
  `getrandom = { version = "=0.4.4", features = ["sys_rng"] }`, `pkcs8 = { version = "=0.11.0", features = ["std", "encryption", "3des", "sha1-insecure"] }`, `pkcs5 = { version = "=0.8.1", features = ["alloc", "pbes2", "3des", "sha1-insecure"] }`, `hmac = "=0.13.0"`, `aes = "=0.9.4"`, `cbc = { version = "=0.2.1", features = ["alloc"] }`, `des = "=0.9.0"`, `rc2 = "=0.9.0"`, `zeroize = { version = "=1.9.2", features = ["alloc"] }`; and changed features: `p256`/`p384`/`p521`/`k256` `features = ["ecdsa", "std", "pkcs8"]`, `ecdsa` `features = ["algorithm", "der", "digest", "std", "pkcs8"]`, `ed25519-dalek` `features = ["fast", "alloc", "digest", "rand_core", "pkcs8", "zeroize"]`. Everything else stays pinned as in M2. `sha1-insecure` is for **reading** old PBES2 files only; we never encrypt with SHA-1 except the explicit legacy PKCS#12 option.
- No smartcard/PKCS#11, no encrypted database, no XCA `.xdb` (user decisions). Migration from XCA is via PEM/PKCS#12 import.
- Private keys are stored as unencrypted PEM, files 0600 (Unix), with the one-time notice "Private keys are stored unencrypted, with file permissions 0600." Private keys and passwords are never written to `session.json`, `settings.json`, `workspace.json`, toasts, logs or reports (M1 ruling L2 still applies to workbench tabs). Passwords and decrypted key bytes live in `zeroize::Zeroizing` buffers.
- Anti-goals: never report a certificate as valid when it is not (the M2 validator is not changed or weakened; workspace data only adds sources, CRLs and explicitly trusted anchors); never silently change bytes (imports never modify the source file, re-sign keeps the TBS bytes); never lose private keys (no overwrite, confirmed delete).
- Fail closed when creating: every certificate, CSR and CRL is re-parsed with M2's parser and its signature verified with `sig::verify` before anything is written; a failure writes nothing and says why.
- Explicit time (M2 ruling P13): pki-core functions that need "now" take `now: DateTime<Utc>`; no `Utc::now()` in pki-core. The app passes `app.now()`, so tests set `app.clock`.
- Work limits on hostile input: files, PEM text and PKCS#12 bodies are capped at 16 MiB (`asn1_core::input::MAX_INPUT_BYTES`), PBKDF2 at 10,000,000 iterations, scrypt at 256 MiB (`128·r·N`) and `p ≤ 16`, PKCS#12 MAC KDF iterations at 10,000,000, BER nesting at 64, workspace scans at 10,000 files per folder. Hitting one is an explained refusal before the work starts.
- Text from files (names, CNs, friendly names, file names, notices) is shown through `pki_core::escape_text` once (M2 ruling S6); user-typed text is shown as typed.
- English only, sentence case, errors say what happened and what to do, full sentences end with a period. Patina palette, Inter UI, JetBrains Mono for serials, fingerprints, file names and permissions. Icons from `assets/icons` (`nav-keys`, `nav-requests`, `nav-crls`, `nav-templates`, `generate-key`, `import`, `export`, `renew`, `revoke`, `sign`, `delete`, `lock`, `unlock`, `trust-anchor`; entity `key-private`, `key-public`, `csr`, `crl`, `template`, `pkcs12-bundle`).
- egui 0.38. kittest tests use `RustyApp::new_for_test` (temp config dir, fake clipboard, offline, `JobRunner::Inline`), set `app.clock`, never touch the network, the OS trust store, file dialogs or the real config dir. Code that needs a path from a dialog has a `…_at(app, path)` variant the dialog calls and the tests call (as M2's `export_report_to`).
- `cargo fmt` clean and `cargo clippy --workspace --all-targets -- -D warnings` clean after every task. `cargo test --workspace` green after every task.
- Work on branch `m3-workspace-management` from `m2-certificates-validation`. Never commit `ref/`, `target/` or `.DS_Store`. Do not re-run `tools/gen_pki_fixtures.sh` (it replaces every M2 fixture key).

## Review Focus

1. **Real-world PKCS#12 files.** Windows and legacy exports (RC2-40 + 3DES + SHA-1 MAC), BER indefinite lengths, files without a MAC, certificate-only files, BMPString friendly names, and a wrong password, which must say "wrong password", never crash or import garbage. Pinned by `reads_windows_sample_pfx`, `reads_ber_indefinite_pfx`, `reads_openssl_legacy_pfx`, `nomac_pfx_imports_with_notice`, `wrong_pfx_password_is_explained` (Task 6).
2. **Hostile key-derivation parameters** in an imported key or PKCS#12 (2^31 PBKDF2 iterations, scrypt N = 2^30, a MAC iteration count of 2^31). The import must refuse before deriving anything. Pinned by `refuses_excessive_iterations_before_work`, `refuses_huge_scrypt` (Task 3) and `refuses_excessive_mac_iterations` (Task 6).
3. **Never overwrite or lose a key file.** A same-named key already in `keys/` (made outside the app), two keys given one name, a delete clicked by mistake, an export onto an existing world-readable file. Pinned by `new_files_never_overwrite`, `key_files_are_owner_only` (Task 7), `delete_needs_confirmation` and `key_export_is_owner_only_even_over_existing_file` (Task 10).
4. **The folder edited outside the app.** Files deleted, added or renamed, garbage and 20 MB files, a non-UTF-8 file name, an unreadable file, a symlink, an encrypted key dropped into `keys/`. Rescans must survive with notices and keep metadata keyed by content. Pinned by `rescan_survives_outside_edits` and `rename_outside_keeps_metadata` (Task 7) and `rescan_on_focus_picks_up_new_files` (Task 10).
5. **What we create must be what it claims, and chain.** Issuer bytes equal the CA's subject bytes, serials are unique per CA, times switch from UTCTime to GeneralizedTime at 2050, "no well-defined expiry" is `99991231235959Z`, KU bits use DER's trailing-zero rule, and a stale "Valid" can't survive a workspace change. Pinned by `time_encoding_boundaries`, `named_bits_drop_trailing_zeros` (Task 1), `issued_chain_validates` (Task 5), `duplicate_serial_refused` (Task 8), `agrees_with_openssl_on_generated_artifacts` (Task 9) and `workspace_change_clears_verdict` (Task 15).

---

## File Structure

```
Cargo.toml                                   + pinned M3 crates and feature additions
tools/gen_m3_fixtures.sh                     openssl CLI: keys in every format, encrypted keys, PKCS#12 files (adds files only)
crates/pki-core/
  Cargo.toml                                 + new dependencies, added per task
  src/lib.rs                                 + new modules
  src/der_write.rs                           DER encoding helpers
  src/pem.rs                                 PEM blocks with RFC 1421 headers: parse and encode
  src/time.rs                                + encode_time, NO_WELL_DEFINED_EXPIRY
  src/alg.rs                                 + AlgorithmId::to_der, SigHash, sig_hash_of
  src/source.rs                              is_pfx becomes pub(crate)
  src/privkey.rs                             PrivateKey: parse, generate, sign, PKCS#8/public export
  src/pbe.rs                                 PBES2 (capped), PKCS#12 KDF and PBE, OpenSSL DEK-Info
  src/spec/mod.rs                            SpecError, re-exports
  src/spec/subject.rs                        subject rows ↔ Name DER
  src/spec/extensions.rs                     ExtensionSpec → Extension DER, general-name text
  src/spec/template.rs                       Template, ValiditySpec, Draft, built-ins, apply
  src/create.rs                              certificates, CSRs, CRLs, renew, re-sign, serials
  src/ber.rs                                 BER → DER normalisation
  src/pkcs12.rs                              PFX read and write
  src/pkcs7.rs                               certs-only SignedData writer
  src/import.rs                              import_bytes: everything a file holds
  src/workspace/mod.rs                       Workspace, items, ids, links, CertSource feeds
  src/workspace/meta.rs                      workspace.json model
  src/workspace/files.rs                     slugs, create_new writes, permissions, delete
  src/workspace/scan.rs                      open/rescan
  src/workspace/ops.rs                       generate, request, issue, renew, revoke, CRL, import, export, trust
  tests/data/fixtures/m3/*                   generated by tools/gen_m3_fixtures.sh
  tests/openssl_m3.rs                        openssl CLI accepts what we create
app/src/
  app.rs, shell.rs, commands.rs              Screen variants, sidebar, workspace switcher, status bar, commands
  state/settings.rs                          + WorkspacePrefs
  workspace/mod.rs                           WsState, open/create/close, rescan on focus, notice, empty state, status
  workspace/transfer.rs                      Import… (password prompt), Export… panel, delete confirmation
  workspace/keys_view.rs                     Keys screen and New key panel
  workspace/forms.rs                         subject rows, extension and validity editors (wizard + templates)
  workspace/new_item.rs                      New certificate / New request side panel
  workspace/requests_view.rs, crls_view.rs, templates_view.rs
  pki/cert_list.rs                           + workspace certificates and their actions
  pki/validate_view.rs                       + workspace pool and CRLs, "Workspace CAs"
  pki/detail.rs, pki/mod.rs                  + Re-sign with workspace key…, Import into workspace…
app/tests/common/mod.rs                      shared harness, fixtures, temp workspace helpers
app/tests/ws_app.rs, ws_keys.rs, ws_new.rs, ws_certs.rs, ws_lists.rs, ws_validate.rs
app/tests/smoke.rs                           + milestone3_smoke
README.md, NOTICE.md
```

## Task order and parallel lanes

| Task | Title | Depends on |
|---|---|---|
| 1 | Foundation: crates, DER/PEM writing, time encoding, M3 fixtures | — |
| 2 | Private keys: parse, generate, sign, export | 1 |
| 3 | Password-based encryption and encrypted keys | 1, 2 |
| 4 | Subjects, extension specs and templates | 1 |
| 5 | Creating certificates, CSRs and CRLs | 2, 4 |
| 6 | PKCS#12, PKCS#7 and the import classifier | 2, 3 |
| 7 | Workspace store: folder, metadata, scan, links | 2, 4 |
| 8 | Workspace operations | 5, 6, 7 |
| 9 | Cross-check generated artefacts with the openssl CLI | 8 |
| 10 | Workspace in the app: switcher, screens, import, export, delete | 8 |
| 11 | Keys screen | 10 |
| 12 | New certificate and New request panel | 10 |
| 13 | Certificates screen: workspace certificates and actions | 12 |
| 14 | Requests, CRLs and Templates screens | 12 |
| 15 | Validate with the workspace, and Re-sign with workspace key | 10 |
| 16 | README, NOTICE, milestone smoke test and release check | all |

Lanes: after 1 → {2, 4}; after 2 → {3}; after 2+4 → {5, 7}; after 2+3 → {6}; 8 joins; then {9, 10}; after 10 → {11, 12, 15}; after 12 → {13, 14}; 16 last. Tasks 10–15 each own their files; Task 10 creates every app module and command they fill (M2 ruling P8 pattern), and each GUI task has its own test file, so parallel lanes don't edit the same file.

---

### Task 1: Foundation: crates, DER/PEM writing, time encoding, M3 fixtures

**Depends on:** none.

**Files:**
- Modify: `Cargo.toml`, `crates/pki-core/Cargo.toml` (+ `base64ct.workspace = true`), `crates/pki-core/src/lib.rs`, `crates/pki-core/src/time.rs`, `crates/pki-core/src/alg.rs`
- Create: `crates/pki-core/src/der_write.rs`, `crates/pki-core/src/pem.rs`, `tools/gen_m3_fixtures.sh`, `crates/pki-core/tests/data/fixtures/m3/*`

**Interfaces:**
- Produces (`der_write.rs`, every function returns a complete TLV, lengths minimal via `asn1_core::encode::encode_length`):
  ```rust
  pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8>;
  pub fn seq(parts: &[&[u8]]) -> Vec<u8>;                 // 0x30
  pub fn set_of(parts: &[&[u8]]) -> Vec<u8>;              // 0x31, elements sorted as X.690 §11.6 (bytewise, shorter padded with 0)
  pub fn uint(be: &[u8]) -> Vec<u8>;                      // INTEGER from unsigned big-endian: leading zeros stripped, 0x00 added when the top bit is set, empty → 0
  pub fn uint_u64(v: u64) -> Vec<u8>;
  pub fn oid(o: &const_oid::ObjectIdentifier) -> Vec<u8>;
  pub fn boolean(b: bool) -> Vec<u8>;                     // 0xFF for true
  pub fn null() -> Vec<u8>;
  pub fn octet_string(b: &[u8]) -> Vec<u8>;
  pub fn bit_string(unused: u8, b: &[u8]) -> Vec<u8>;
  pub fn named_bits(bits: u16) -> Vec<u8>;                // bit i = RFC 5280 bit i; trailing zero bits removed (X.690 §11.2.2)
  pub fn enumerated(v: u8) -> Vec<u8>;
  pub fn utf8(s: &str) -> Vec<u8>; pub fn printable(s: &str) -> Vec<u8>; pub fn ia5(s: &str) -> Vec<u8>; pub fn bmp(s: &str) -> Vec<u8>;
  pub fn context(n: u8, constructed: bool, content: &[u8]) -> Vec<u8>;   // n ≤ 30
  ```
- Produces (`pem.rs`):
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct PemBlock { pub label: String, pub headers: Vec<(String, String)>, pub der: Vec<u8> }
  pub fn is_pem(bytes: &[u8]) -> bool;                                   // contains "-----BEGIN "
  pub fn parse_blocks(bytes: &[u8]) -> Result<Vec<PemBlock>, crate::ParseError>;
  pub fn encode(label: &str, der: &[u8]) -> String;                     // 64-column Base64, LF, trailing newline
  ```
  Parsing rules: text before, between and after blocks is ignored; CRLF and LF; `BEGIN`/`END` labels must match; RFC 1421 headers (`Name: value` lines, continuation lines starting with whitespace) end at the first blank line or the first line that isn't a header; the body ignores whitespace; a block that doesn't decode is an error naming the label (`what: "PEM block"`). Uses `base64ct`.
- Produces (`time.rs`): `pub fn encode_time(t: DateTime<Utc>) -> Vec<u8>` (UTCTime `YYMMDDHHMMSSZ` for years 1950–2049, GeneralizedTime `YYYYMMDDHHMMSSZ` otherwise; sub-seconds dropped) and `pub const NO_WELL_DEFINED_EXPIRY: &str = "99991231235959Z"` plus `pub fn no_well_defined_expiry() -> DateTime<Utc>`.
- Produces (`alg.rs`): `impl AlgorithmId { pub fn to_der(&self) -> Vec<u8> }` (SEQUENCE of the OID and the raw `params` TLV when present).
- Produces: fixtures in `crates/pki-core/tests/data/fixtures/m3/`, password `rusty-test` for every encrypted one, generated by `tools/gen_m3_fixtures.sh` with `-provider default -provider legacy` where needed. The script only writes into `m3/` and reuses `../int.pem`, `../int.key`, `../root.pem`.

| File | How |
|---|---|
| `rsa2048.key`, `p256.key`, `p384.key`, `p521.key`, `secp256k1.key`, `ed25519.key` | `openssl genpkey` (PKCS#8 PEM) |
| `{each of the above}.pub` | `openssl pkey -pubout` of the same key (SPKI PEM) |
| `rsa2048-pkcs1.key` | `openssl rsa -in rsa2048.key -traditional` (`RSA PRIVATE KEY`) |
| `p256-sec1.key` | `openssl ec -in p256.key` (`EC PRIVATE KEY`) |
| `p256.der` | `openssl pkey -in p256.key -outform DER` (PKCS#8 DER) |
| `rsa2048-dekinfo.key` | `openssl rsa -in rsa2048.key -aes256 -traditional -passout pass:rusty-test` |
| `p256-enc-aes256.key` | `openssl pkcs8 -topk8 -in p256.key -v2 aes256 -v2prf hmacWithSHA256` |
| `p256-enc-des3-sha1.key` | `openssl pkcs8 -topk8 -in p256.key -v2 des3 -v2prf hmacWithSHA1` |
| `p256-enc-scrypt.key` | `openssl pkcs8 -topk8 -in p256.key -scrypt` |
| `p256-enc-pbe-sha1-3des.key` | `openssl pkcs8 -topk8 -in p256.key -v1 PBE-SHA1-3DES` |
| `dsa2048.key`, `brainpool256.key`, `ed448.key` | `openssl genpkey` (DSA 2048, EC brainpoolP256r1, Ed448), PKCS#8 PEM |
| `brainpool256-sec1.key` | `openssl ec -in brainpool256.key` (has the public key) |
| `int.p12` | `openssl pkcs12 -export -in ../int.pem -inkey ../int.key -certfile ../root.pem -name "Rusty Test Issuing CA"` (AES/PBKDF2, SHA-256 MAC) |
| `int-legacy.p12` | same with `-legacy` (RC2-40 certificates, 3DES key, SHA-1 MAC) |
| `int-3des.p12` | same with `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1` |
| `int-nomac.p12` | same with `-nomac` |
| `certs-only.p12` | `openssl pkcs12 -export -nokeys -in ../int.pem -certfile ../root.pem` |
| `int-pbmac1.p12` | same as `int.p12` with `-pbmac1_pbkdf2` |

- [ ] **Step 1: Write failing tests** (unit tests in each module):
  - `der_write`: `uint(&[0x80]) == [0x02,0x02,0x00,0x80]`; `uint(&[0,0,1]) == [0x02,0x01,0x01]`; `uint(&[]) == [0x02,0x01,0x00]`; `set_of(&[&[0x04,0x01,0x02], &[0x04,0x01,0x01]]) == [0x31,0x06,0x04,0x01,0x01,0x04,0x01,0x02]`; `tlv(0x04, &[0; 200])[..3] == [0x04,0x81,0xC8]`.
  - `named_bits_drop_trailing_zeros`: `named_bits(0b110_0000)` (keyCertSign | cRLSign) `== [0x03,0x02,0x01,0x06]`; `named_bits(0b1)` `== [0x03,0x02,0x07,0x80]`; `named_bits(1 << 8)` (decipherOnly) `== [0x03,0x03,0x07,0x00,0x80]`; `named_bits(0) == [0x03,0x01,0x00]`.
  - `time_encoding_boundaries`: 2049-12-31 23:59:59 → `"\x17\x0d491231235959Z"`; 2050-01-01 00:00:00 → `"\x18\x0f20500101000000Z"`; 1950-01-01 → UTCTime `500101000000Z`; `no_well_defined_expiry()` encodes as `\x18\x0f99991231235959Z`; every encoding round-trips through `time::read_time`.
  - `pem`: `parse_blocks` of `m3/rsa2048-dekinfo.key` gives one block, label `RSA PRIVATE KEY`, headers `[("Proc-Type","4,ENCRYPTED"), ("DEK-Info", <starts with "AES-256-CBC,">)]`; `m3/../bundle.pem` gives 4 `CERTIFICATE` blocks whose DER equals `source::extract(&fixture("bundle.pem"))` items in order; `encode("CERTIFICATE", der)` then `parse_blocks` gives the same DER and every line is ≤ 64 characters; mismatched END label → Err; CRLF input parses.
  - `alg`: `AlgorithmId { oid: SHA256_WITH_RSA, params: Some(vec![5,0]) }.to_der() == hex "300d06092a864886f70d01010b0500"`.
- [ ] **Step 2: Run** `cargo test -p pki-core der_write pem time alg`. Expected: FAIL (modules missing).
- [ ] **Step 3: Implement.** Root `Cargo.toml`: every Global Constraints pin and feature change. `pki-core/Cargo.toml`: `base64ct` only (later tasks add the rest). Write `tools/gen_m3_fixtures.sh` (POSIX sh, `set -eu`, `cd` to `m3/`, refuses to run when `openssl version` is below 3.4), run it once, commit the outputs.
- [ ] **Step 4: Run** `cargo test --workspace`, `cargo test -p asn1-core --test no_c_deps`, clippy and fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): DER and PEM writers, time encoding, M3 crates and fixtures`

---

### Task 2: Private keys: parse, generate, sign, export

**Depends on:** Task 1.

**Files:**
- Create: `crates/pki-core/src/privkey.rs`
- Modify: `crates/pki-core/Cargo.toml` (+ `getrandom`, `pkcs8`, `zeroize`), `crates/pki-core/src/alg.rs`, `crates/pki-core/src/lib.rs`

**Interfaces:**
- Consumes: `der_write`, `pem::PemBlock`, `Spki::from_tlv`/`describe`/`kind`, `KeyKind`, `Curve`, `AlgorithmId`, `oids`.
- Produces (`alg.rs`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  pub enum SigHash { Sha256, Sha384, Sha512 }
  impl SigHash { pub fn label(self) -> &'static str /* "SHA-256" … */; pub const ALL: [SigHash; 3]; }
  pub fn sig_hash_of(alg: &AlgorithmId) -> Option<SigHash>;   // from sha*WithRSAEncryption / ecdsa-with-SHA*; None otherwise
  ```
  (`serde` with `derive` joins pki-core's dependencies here.)
- Produces (`privkey.rs`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum KeyAlgorithm { Rsa(u32), P256, P384, P521, Secp256k1, Ed25519 }
  impl KeyAlgorithm { pub const CHOICES: [KeyAlgorithm; 8]; /* RSA 2048, 3072, 4096, P-256, P-384, P-521, secp256k1, Ed25519 */
                      pub fn label(self) -> &'static str; /* "RSA 2048", "EC P-256", "EC secp256k1", "Ed25519" */ }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum KeyFormat { Pkcs8, Pkcs1, Sec1, DsaTraditional, EncryptedPkcs8, EncryptedPem }
  impl KeyFormat { pub fn label(self) -> &'static str; /* "PKCS#8", "PKCS#1", "SEC1", "DSA (traditional)", "Encrypted PKCS#8", "Encrypted PEM" */ }
  pub enum PrivateKey {
      Rsa(Box<rsa::PrivateKey>), P256(p256::SecretKey), P384(p384::SecretKey), P521(p521::SecretKey),
      Secp256k1(k256::SecretKey), Ed25519(ed25519_dalek::SigningKey),
      VerifyOnly { kind: KeyKind, spki: Option<Spki>, label: String, der: zeroize::Zeroizing<Vec<u8>> },
  }
  pub struct ParsedKey { pub key: PrivateKey, pub format: KeyFormat }
  pub struct Signed { pub algorithm: AlgorithmId, pub signature: Vec<u8> }
  #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
  pub enum KeyError {
      #[error("This key is encrypted. Enter its password to import it.")] Encrypted,
      #[error("This key can't be read: {0}.")] Unreadable(String),
      #[error("Rusty ASN.1 can only verify with {0} keys, not sign.")] CantSign(String),
      #[error("The system's random number generator failed, so nothing was created.")] Rng,
      #[error("The password is wrong, or the file is damaged.")] WrongPassword,   // used from Task 3
      #[error("{0}")] Unsupported(String),                                       // used from Task 3
  }
  impl PrivateKey {
      pub fn generate(alg: KeyAlgorithm) -> Result<PrivateKey, KeyError>;
      pub fn from_der(der: &[u8]) -> Result<ParsedKey, KeyError>;
      pub fn from_pem_block(block: &PemBlock) -> Result<ParsedKey, KeyError>;
      pub fn spki(&self) -> Option<Spki>;
      pub fn describe(&self) -> String;            // "RSA 2048", "EC P-256", "Ed25519", "DSA 2048" (Spki::describe when known)
      pub fn can_sign(&self) -> bool;
      pub fn default_hash(&self) -> Option<SigHash>;
      pub fn hashes(&self) -> &'static [SigHash];  // empty for Ed25519 and verify-only keys
      pub fn sign(&self, message: &[u8], hash: Option<SigHash>) -> Result<Signed, KeyError>;
      pub fn to_pkcs8_der(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyError>;  // verify-only: its stored DER
      pub fn storage_pem(&self) -> Result<zeroize::Zeroizing<String>, KeyError>;     // "PRIVATE KEY" PEM, verify-only: original label
  }
  ```
- **Rules:**
  - `from_der` tries PKCS#8 `PrivateKeyInfo` (v1 and v2, via `pkcs8::PrivateKeyInfoRef`), then PKCS#1 `RSAPrivateKey` (`rsa::pkcs1::DecodeRsaPrivateKey`), then SEC1 `ECPrivateKey` (curve from `parameters [0]`; none → `Unreadable("it names no curve")`); an `EncryptedPrivateKeyInfo` shape (SEQUENCE { AlgorithmIdentifier, OCTET STRING }) → `Encrypted`. Labels in `from_pem_block`: `PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`; `ENCRYPTED PRIVATE KEY` or a `Proc-Type: 4,ENCRYPTED` header → `Encrypted`; other labels → `Unreadable("a {label} block isn't a private key")`.
  - Keys that aren't one of the six signing types become `VerifyOnly`, with `spki` taken from the PKCS#8 v2 `publicKey [1]` or SEC1 `publicKey [1]` when present (algorithm identifier rebuilt from the key's own), else `None`. `describe` for a verify-only key without an SPKI comes from its algorithm OID (`"DSA"`, `"EC brainpoolP256r1"`, `"Ed448"`). `CantSign` names the family: `DSA`, `brainpoolP256r1`, `Ed448`.
  - Signature algorithms: RSA PKCS#1 v1.5 `sha{256,384,512}WithRSAEncryption` with NULL params; ECDSA `ecdsa-with-SHA{256,384,512}` **without** params (M2's verifier rejects NULL), DER signature via `sign_prehash` with the chosen hash; Ed25519 OID 1.3.101.112 without params, `hash` must be `None`. A hash not in `hashes()` → `Unsupported("Choose SHA-256, SHA-384 or SHA-512 for this key.")` (Ed25519 with a hash: `"Ed25519 keys sign without a separate hash."`).
  - Generation uses `getrandom::SysRng`; any RNG error → `Rng`. RSA uses e = 65537 (`rsa::PrivateKey::new`).
  - Decrypted and encoded key bytes are `Zeroizing`; `PrivateKey` implements `Debug` without key material (`PrivateKey(EC P-256)`).

- [ ] **Step 1: Write failing tests** (unit tests in `privkey.rs`; read key files raw with `std::fs::read(fixture_path("m3/…"))`):
  - `generate_each_algorithm_signs_and_verifies`: for `[Rsa(2048), P256, P384, P521, Secp256k1, Ed25519]`: generate, `sign(b"tbs", key.default_hash())`, assert `sig::verify(&s.algorithm, b"tbs", &s.signature, &key.spki().unwrap(), None) == SigOutcome::Valid`; also P-256 signed with `Some(SigHash::Sha512)` verifies; `describe()` is `"RSA 2048"`, `"EC P-256"`, `"EC P-384"`, `"EC P-521"`, `"EC secp256k1"`, `"Ed25519"`.
  - `parses_openssl_keys`: for `rsa2048.key, rsa2048-pkcs1.key, p256.key, p256-sec1.key, p256.der, p384.key, p521.key, secp256k1.key, ed25519.key`, the parsed key's `spki().unwrap().der` equals the DER of the matching `.pub` file; formats are `Pkcs8`, `Pkcs1`, `Pkcs8`, `Sec1`, `Pkcs8`, ….
  - `verify_only_keys`: `dsa2048.key` → `!can_sign()`, `sign` → `Err(CantSign("DSA"))` whose text is `"Rusty ASN.1 can only verify with DSA keys, not sign."`; `brainpool256-sec1.key` → `describe() == "EC brainpoolP256r1"` and `spki()` is `Some`; `ed448.key` → `describe() == "Ed448"`.
  - `pkcs8_round_trip`: generated P-256 and Ed25519 → `to_pkcs8_der` → `from_der` → same SPKI; `storage_pem` starts with `-----BEGIN PRIVATE KEY-----`.
  - `encrypted_input_is_reported`: `p256-enc-aes256.key` and `rsa2048-dekinfo.key` → `Err(KeyError::Encrypted)`.
  - `algorithm_ids`: RSA/SHA-256 `to_der() == hex "300d06092a864886f70d01010b0500"`, P-384/SHA-384 `== "300a06082a8648ce3d040303"`, Ed25519 `== "300506032b6570"`.
  - `key_parse_never_panics`: every prefix of `p256.der` and the DER with each byte XOR 0xFF (one at a time) gives `Ok` or `Err`, never a panic.
  - `debug_hides_key_material`: `format!("{:?}", key)` doesn't contain the hex of the private scalar.
- [ ] **Step 2: Run** `cargo test -p pki-core privkey`. Expected: FAIL.
- [ ] **Step 3: Implement** as specified.
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS (RSA 2048 generation is about 0.3 s in debug; no test generates 3072/4096 except the `#[ignore]` test `generate_rsa_4096_signs` run in Task 16).
- [ ] **Step 5: Commit** `feat(pki): private keys: parse, generate, sign and export`

---

### Task 3: Password-based encryption and encrypted keys

**Depends on:** Tasks 1, 2.

**Files:**
- Create: `crates/pki-core/src/pbe.rs`
- Modify: `crates/pki-core/src/privkey.rs`, `crates/pki-core/Cargo.toml` (+ `pkcs5`, `hmac`, `aes`, `cbc`, `des`, `rc2`, `md-5`, `sha1`/`sha2` already present), `crates/pki-core/src/lib.rs`

**Interfaces:**
- Consumes: `AlgorithmId`, `read_algorithm`, `der_write`, `PemBlock`, `KeyError`, `PrivateKey::from_der`.
- Produces (`pbe.rs`):
  ```rust
  pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
  pub const MAX_SCRYPT_BYTES: u64 = 256 * 1024 * 1024;   // 128·r·N
  pub const MAX_SCRYPT_P: u32 = 16;
  pub const PBES2_ITERATIONS: u32 = 600_000;
  #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Pkcs12Hash { Sha1, Sha224, Sha256, Sha384, Sha512 }
  pub fn pkcs12_kdf(hash: Pkcs12Hash, password: &str, salt: &[u8], id: u8, iterations: u32, len: usize) -> zeroize::Zeroizing<Vec<u8>>;
  pub fn decrypt(alg: &AlgorithmId, password: &str, ciphertext: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyError>;
  pub fn encrypt_pbes2(password: &str, plaintext: &[u8], iterations: u32) -> Result<(AlgorithmId, Vec<u8>), KeyError>;   // PBKDF2-HMAC-SHA256, 16-byte salt, AES-256-CBC, random IV
  pub fn encrypt_pkcs12_3des(password: &str, plaintext: &[u8], iterations: u32) -> Result<(AlgorithmId, Vec<u8>), KeyError>;  // 8-byte salt
  pub fn decrypt_dek_info(dek_info: &str, password: &str, body: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyError>;
  ```
- Produces (`privkey.rs`):
  ```rust
  impl PrivateKey {
      pub fn from_der_with_password(der: &[u8], password: &str) -> Result<ParsedKey, KeyError>;      // EncryptedPrivateKeyInfo → format EncryptedPkcs8
      pub fn from_pem_block_with_password(block: &PemBlock, password: &str) -> Result<ParsedKey, KeyError>;  // + DEK-Info → EncryptedPem
      pub fn to_encrypted_pkcs8_der(&self, password: &str) -> Result<Vec<u8>, KeyError>;            // PBES2_ITERATIONS; verify-only keys too
  }
  ```
- **Rules:**
  - `decrypt` dispatch by OID: PBES2 `1.2.840.113549.1.5.13` → `pkcs5::pbes2::Parameters` parsed from `alg.params`; before deriving, PBKDF2 iterations above `MAX_PBKDF2_ITERATIONS` → `Unsupported("This file asks for {n} key-derivation rounds; Rusty ASN.1 stops at 10000000.")`; scrypt with `128·r·2^log_n > MAX_SCRYPT_BYTES` or `p > 16` → `Unsupported("This file asks for more memory to derive its key than Rusty ASN.1 allows (256 MiB).")`. PKCS#12 PBE `1.2.840.113549.1.12.1.{3,4,5,6}` (3-key 3DES, 2-key 3DES, RC2-128, RC2-40): params `SEQUENCE { salt OCTET STRING, iterations INTEGER }`, same iteration cap, key `pkcs12_kdf(Sha1, …, id 1, …, key_len)`, IV `id 2`, 8 bytes, CBC with PKCS#7 padding. RC4 `…12.1.1`/`…12.1.2` → `Unsupported("This file is encrypted with RC4, which Rusty ASN.1 can't read.")`; any other OID → `Unsupported("This file is encrypted with {name or dotted OID}, which Rusty ASN.1 can't read.")`.
  - `pkcs12_kdf` is RFC 7292 Appendix B.2 with the password as a BMPString (UTF-16BE) followed by two zero bytes; `v` is 64 bytes for SHA-1/224/256 and 128 for SHA-384/512.
  - A padding error, or plaintext that doesn't then parse as the expected structure, is `WrongPassword` (the two can't be told apart).
  - DEK-Info: `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `DES-EDE3-CBC`, comma, IV hex; key = OpenSSL `EVP_BytesToKey(MD5, salt = first 8 IV bytes, count 1)`. Other ciphers → `Unsupported("This key is encrypted with {cipher}, which Rusty ASN.1 can't read.")`.

- [ ] **Step 1: Write failing tests** (unit tests in `pbe.rs` and `privkey.rs`):
  - `pkcs12_kdf_matches_openssl` (values from `openssl kdf … PKCS12KDF`, password `rusty-test`, salt `0001020304050607`, 2048 iterations): SHA-1 id 1 len 24 → `89511b1178fe934d888f36d574d465c6f0cfebb748e66467`; SHA-1 id 2 len 8 → `b9c7b6df160cfcc8`; SHA-256 id 3 len 32 → `17facd49e1578f4c36d70659ab3f0bf29d6846f75dd5b0ee703f88810fc41dc5`.
  - `decrypts_openssl_encrypted_keys`: `p256-enc-aes256.key`, `p256-enc-des3-sha1.key`, `p256-enc-scrypt.key`, `p256-enc-pbe-sha1-3des.key` with `rusty-test` → SPKI equals `p256.pub`, format `EncryptedPkcs8`; `rsa2048-dekinfo.key` → SPKI equals `rsa2048.pub`, format `EncryptedPem`.
  - `wrong_password_is_reported`: each of the above with `"nope"` → `Err(KeyError::WrongPassword)`.
  - `refuses_excessive_iterations_before_work`: an `EncryptedPrivateKeyInfo` built with `der_write` (PBES2, PBKDF2 iterations 2,000,000,000, any salt/IV/ciphertext) → `Err(Unsupported(m))` with `m == "This file asks for 2000000000 key-derivation rounds; Rusty ASN.1 stops at 10000000."`, in under 1 s.
  - `refuses_huge_scrypt`: scrypt params log_n 30, r 8, p 1 → the memory message, under 1 s.
  - `rc4_is_named`: alg OID `1.2.840.113549.1.12.1.1` → `"This file is encrypted with RC4, which Rusty ASN.1 can't read."`.
  - `encrypted_export_round_trip`: generated P-256 → `to_encrypted_pkcs8_der("pw")` → `from_der_with_password(…, "pw")` → same SPKI; the outer algorithm OID is PBES2 and the PBKDF2 iteration count read back is 600,000.
  - `pkcs12_3des_round_trip`: `encrypt_pkcs12_3des("pw", b"hello", 2048)` then `decrypt` → `b"hello"`.
- [ ] **Step 2: Run** `cargo test -p pki-core pbe privkey`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): password-based encryption and encrypted key import/export`

---

### Task 4: Subjects, extension specs and templates

**Depends on:** Task 1.

**Files:**
- Create: `crates/pki-core/src/spec/{mod.rs,subject.rs,extensions.rs,template.rs}`
- Modify: `crates/pki-core/src/lib.rs`, `crates/pki-core/Cargo.toml` (+ `serde`, `serde_json`)

**Interfaces:**
- Consumes: `der_write`, `Name`, `Atv::text`, `Spki::key_sha1`, `Certificate::subject_key_id` (ext.rs), `cert::Extension`, `oids`.
- Produces (`spec/mod.rs`):
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
  #[error("{field}: {message}")]
  pub struct SpecError { pub field: &'static str, pub message: String }
  ```
- Produces (`spec/subject.rs`):
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  pub struct SubjectRow { pub attr: String, pub value: String }       // attr: short name below, or a dotted OID
  pub const SUBJECT_ATTRIBUTES: [(&str, &str, ObjectIdentifier, usize); 14];   // (short, label, oid, max chars)
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum SubjectInput { Rows(Vec<SubjectRow>), Der(Vec<u8>) }       // Der: kept byte for byte (from a CSR or a renewed certificate)
  pub fn encode_subject(rows: &[SubjectRow]) -> Result<Vec<u8>, SpecError>;   // Name DER
  pub fn subject_der(input: &SubjectInput) -> Result<Vec<u8>, SpecError>;
  pub fn rows_from_name(name: &Name) -> Option<Vec<SubjectRow>>;
  pub fn common_name(input: &SubjectInput) -> Option<String>;
  ```
  The attribute table, in this order: `CN` Common name 64, `O` Organisation 64, `OU` Organisational unit 64, `C` Country 2, `ST` State or province 128, `L` Locality 128, `street` Street address 128, `emailAddress` Email address 255, `serialNumber` Serial number 64, `DC` Domain component 63, `title` Title 64, `GN` Given name 64, `SN` Surname 64, `UID` User ID 256.
- Produces (`spec/extensions.rs`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  pub enum BasicConstraintsSpec { #[default] Omit, NotCa, Ca { path_len: Option<u8> } }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  #[serde(rename_all = "camelCase")]
  pub enum KeyUsageBit { DigitalSignature, NonRepudiation, KeyEncipherment, DataEncipherment, KeyAgreement, KeyCertSign, CrlSign, EncipherOnly, DecipherOnly }
  #[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  pub struct PolicySpec { pub oid: String, pub cps: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  #[serde(default)]
  pub struct ExtensionSpec {
      pub basic_constraints: BasicConstraintsSpec, pub basic_constraints_critical: bool,
      pub key_usage: Vec<KeyUsageBit>, pub key_usage_critical: bool,
      pub extended_key_usage: Vec<String>, pub extended_key_usage_critical: bool,   // "serverAuth", "clientAuth", "codeSigning", "emailProtection", "timeStamping", "OCSPSigning" or a dotted OID
      pub subject_alt_names: Vec<String>,                                          // one GeneralName per entry, see parse_general_name
      pub subject_key_id: bool, pub authority_key_id: bool,
      pub crl_distribution_points: Vec<String>, pub ocsp: Vec<String>, pub ca_issuers: Vec<String>,   // URIs
      pub policies: Vec<PolicySpec>,
      pub permitted_subtrees: Vec<String>, pub excluded_subtrees: Vec<String>, pub name_constraints_critical: bool,
  }
  pub struct ExtContext<'a> { pub subject_cn: Option<String>, pub subject_spki: &'a Spki, pub issuer: Option<&'a Certificate> /* None: self-signed */ }
  pub fn encode_extensions(spec: &ExtensionSpec, ctx: &ExtContext) -> Result<Vec<Extension>, SpecError>;
  pub fn extensions_der(exts: &[Extension]) -> Vec<u8>;            // SEQUENCE OF Extension (critical omitted when false)
  pub fn parse_general_name(text: &str) -> Result<Vec<u8>, String>;  // the GeneralName TLV
  pub fn parse_subtree(text: &str) -> Result<Vec<u8>, String>;       // GeneralSubtree TLV
  ```
- Produces (`spec/template.rs`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  pub enum ValidityUnit { #[default] Days, Months, Years }
  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  #[serde(default)]
  pub struct ValiditySpec { pub amount: u32, pub unit: ValidityUnit, pub midnight: bool, pub no_expiry: bool }   // Default: 365 Days, false, false
  impl ValiditySpec { pub fn range(&self, start: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), SpecError>; }
  #[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
  #[serde(default)]
  pub struct Template { pub format: String, pub name: String, pub comment: String, pub subject: Vec<SubjectRow>, pub extensions: ExtensionSpec, pub validity: ValiditySpec }
  pub const TEMPLATE_FORMAT: &str = "rusty-asn1-template/1";
  #[derive(Debug, Clone, PartialEq, Eq, Default)]
  pub struct Draft { pub subject: Vec<SubjectRow>, pub extensions: ExtensionSpec, pub validity: ValiditySpec }
  pub fn builtin_templates() -> Vec<Template>;
  pub fn apply_subject(draft: &mut Draft, t: &Template);
  pub fn apply_extensions(draft: &mut Draft, t: &Template);
  pub fn apply_all(draft: &mut Draft, t: &Template);
  impl Template { pub fn from_json(bytes: &[u8]) -> Result<Template, SpecError>; pub fn to_json(&self) -> Vec<u8>; }
  ```
- **Rules:**
  - **Subject rows are in display order** (as `Name::display` prints them: CN first). `encode_subject` writes one single-attribute RDN per row in **reverse**, so the last row is the first RDN. `rows_from_name` returns display order, or `None` when an RDN has several attributes, an attribute isn't in the table, or a value doesn't decode. Encodings: `C` and `serialNumber` PrintableString, `emailAddress` and `DC` IA5String, everything else UTF8String; dotted OIDs UTF8String.
  - Subject errors (`field: "Subject"`): no rows → `"Add at least one subject field, such as a common name (CN)."`; empty value → `"Enter a value for {label}, or remove the row."`; `C` not two ASCII letters → `"A country (C) is two letters, such as US."`; over the maximum → `"{label} can be at most {n} characters."`; non-ASCII in IA5 → `"{label} can only use ASCII characters."`; non-Printable in PrintableString → `"{label} can only use letters, digits, spaces and ' ( ) + , - . / : = ?"`; unknown short name that isn't a dotted OID → `"\"{attr}\" isn't a subject field Rusty ASN.1 knows. Use a dotted OID instead."`.
  - **Extension order** in the output: basicConstraints, keyUsage, extKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier, subjectAltName, cRLDistributionPoints, authorityInfoAccess, certificatePolicies, nameConstraints. Empty lists and `Omit` produce no extension. basicConstraints NotCa is `30 00` (DEFAULT FALSE omitted); a path length only with Ca. keyUsage uses `der_write::named_bits`. SKI = `Spki::key_sha1()` of the subject key (RFC 5280 method 1). AKI `[0] keyIdentifier` = the issuer's SKI extension value when it has one, else its `spki.key_sha1()`; self-signed → the subject's own SKI value. CRLDP: one DistributionPoint per URI, `fullName` only. AIA: OCSP entries then caIssuers entries. Policies: `PolicyInformation { oid, [CPS qualifier] }`.
  - **General names** (`parse_general_name`, one per entry, surrounding whitespace trimmed): `DNS:` (ASCII only; non-ASCII → `"Enter internationalised domain names in their xn-- form."`), `IP:` (IPv4 or IPv6 via `std::net::IpAddr`), `email:` (must contain one `@`, ASCII), `URI:` (must contain `:` after a scheme), `RID:` (dotted OID). The special entry `DNS:copycn` becomes `DNS:{subject CN}` and is dropped when there's no CN. Anything else → `"\"{text}\" isn't a name. Start it with DNS:, IP:, email:, URI: or RID:."`. Errors are wrapped as `SpecError { field: "Subject alternative names", message }` (or the extension's field name).
  - **Subtrees** (`parse_subtree`): `DNS:example.test`, `email:example.test`/`email:.example.test`/`email:user@example.test`, `URI:.example.test`, `IP:192.0.2.0/24` or `IP:192.0.2.0/255.255.255.0` (and IPv6 `/prefix`), encoded as address‖mask; `minimum`/`maximum` never written.
  - **Validity** (`range`), XCA's semantics: whole seconds; `Days`/`Months`/`Years` added with chrono (`checked_add_months`, months clamp to the month's last day); with `midnight`, notBefore is the start date at 00:00:00 and notAfter the end date **minus one day** at 23:59:59; `no_expiry` → notAfter `no_well_defined_expiry()`; amount 0 without `no_expiry` → `SpecError { field: "Validity", message: "The validity must be at least 1 day." }`; an end after 9999-12-31 → `"The validity ends after the year 9999. Choose a shorter period."`.
  - **Built-ins**, adapted from XCA `misc/*.xca` (decoded settings: CA `ca=1, bcCritical=1, keyUse=96, subKey=1, authKey=1, validN=10, validM=2`; TLS_server `ca=2, keyUse=23, eKeyUse=serverAuth, subAltName=DNS:copycn, validN=365, validM=0`; TLS_client `ca=2, keyUse=29, eKeyUse=clientAuth, validN=365, validM=0`; XCA bit i = RFC 5280 bit i), empty subject:
    - `CA`: `Ca { path_len: None }` critical; key usage keyCertSign, cRLSign, **critical** (adaptation: RFC 5280 says SHOULD be critical); SKI, AKI; 10 years.
    - `TLS server`: NotCa critical; digitalSignature, nonRepudiation, keyEncipherment, keyAgreement (not critical); EKU serverAuth; SAN `DNS:copycn`; SKI, AKI; 365 days.
    - `TLS client`: NotCa critical; digitalSignature, keyEncipherment, dataEncipherment, keyAgreement; EKU clientAuth; SKI, AKI; 365 days.
  - `apply_subject` replaces `draft.subject` only when `t.subject` isn't empty; `apply_extensions` replaces `extensions` and `validity`; `apply_all` does both.
  - `from_json` requires `format == TEMPLATE_FORMAT` (`"This isn't a Rusty ASN.1 template."`) and a non-empty name; JSON larger than 1 MiB is refused.

- [ ] **Step 1: Write failing tests** (unit tests in the `spec` files; `Certificate::from_der(&fixture("leaf.pem"))` for comparisons):
  - `subject_matches_openssl_encoding`: `encode_subject(&[CN=api.example.test, O=Rusty ASN.1 Tests, C=US])` equals `leaf.subject.der` byte for byte, and `rows_from_name(&leaf.subject)` returns those three rows.
  - `subject_errors_are_explained`: `C=USA` → `"Subject: A country (C) is two letters, such as US."`; `[]` → the "Add at least one…" message; CN of 65 characters → `"Subject: Common name can be at most 64 characters."`; `emailAddress=é@x` → ASCII message.
  - `tls_server_extension_values`: `encode_extensions` of the TLS server built-in with `ExtContext { subject_cn: Some("api.example.test".into()), subject_spki: &leaf.spki, issuer: None }` gives, in order, basicConstraints `[0x30, 0x00]` critical; keyUsage `[0x03, 0x02, 0x03, 0xE8]` (bits 0, 1, 2, 4) not critical; EKU `hex "300a06082b06010505070301"`; SKI `der_write::octet_string(&leaf.spki.key_sha1())`; AKI (self-signed: the same key id); SAN `der_write::seq(&[&der_write::context(2, false, b"api.example.test")])`. (Task 5's tests then re-read these through M2's `Certificate` accessors.)
  - `ca_template_key_usage`: CA built-in → keyUsage value `[0x03,0x02,0x01,0x06]`, critical; basicConstraints value `== [0x30,0x03,0x01,0x01,0xFF]`.
  - `aki_uses_issuer_ski`: with `issuer: Some(&int)` → AKI value `== seq(&[&context(0, false, &int.subject_key_id().unwrap())])`.
  - `general_names`: `IP:192.0.2.10` → `[0x87,4,192,0,2,10]`; `IP:2001:db8::1` → tag 0x87 length 16; `RID:1.2.3` → tag 0x88; `DNS:bücher.example` → the xn-- message; `DNX:a` → the "isn't a name" message; `copycn` dropped when no CN (no SAN extension at all).
  - `subtrees`: `IP:192.0.2.0/24` → `30 0a 87 08 c0 00 02 00 ff ff ff 00`; `IP:10.0.0.0/255.0.0.0` the same shape; `DNS:example.test` → `30 0e 82 0c "example.test"`.
  - `validity_ranges`: start 2026-01-31 10:20:30.5 UTC: 1 Months → notAfter 2026-02-28 10:20:30; `midnight` 1 Years → 2026-01-31 00:00:00 to 2027-01-30 23:59:59; `no_expiry` → 9999-12-31 23:59:59; amount 0 → the "at least 1 day" error.
  - `apply_semantics`: draft with rows `[CN=x]`; `apply_subject` with a built-in (empty subject) keeps `[CN=x]`; `apply_extensions(TLS server)` sets EKU `["serverAuth"]` and validity 365 Days; a user template with subject `[O=Acme]` replaces the rows on `apply_all`.
  - `template_json_round_trip`: each built-in → `to_json` → `from_json` → equal; JSON without the format marker → error.
- [ ] **Step 2: Run** `cargo test -p pki-core spec`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): subject rows, extension specs and templates`

---

### Task 5: Creating certificates, CSRs and CRLs

**Depends on:** Tasks 2, 4.

**Files:**
- Create: `crates/pki-core/src/create.rs`
- Modify: `crates/pki-core/src/lib.rs`

**Interfaces:**
- Consumes: `PrivateKey::{sign, spki, can_sign}`, `SigHash`, `sig_hash_of`, `spec::{SubjectInput, subject_der, extensions_der}`, `der_write`, `time::encode_time`, `Certificate`/`Csr`/`Crl::from_der`, `sig::verify`, `Csr::verify_self_signature`, `Certificate::{basic_constraints, key_usage, subject_key_id}`, `RevocationReason`, `oids`.
- Produces:
  ```rust
  pub struct CertParams { pub subject: SubjectInput, pub spki: Spki, pub serial: Vec<u8>, pub not_before: DateTime<Utc>, pub not_after: DateTime<Utc>, pub extensions: Vec<Extension>, pub hash: Option<SigHash> }
  pub enum Signer<'a> { SelfSigned(&'a PrivateKey), Ca { cert: &'a Certificate, key: &'a PrivateKey } }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct RevokedEntry { pub serial: Vec<u8>, pub date: DateTime<Utc>, pub reason: RevocationReason, pub invalidity_date: Option<DateTime<Utc>> }
  #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
  pub enum CreateError {
      #[error(transparent)] Spec(#[from] SpecError),
      #[error(transparent)] Key(#[from] KeyError),
      #[error("{0}")] Refused(String),
      #[error("The new {0} didn't pass its own signature check, so nothing was written.")] SelfCheck(&'static str),
  }
  pub fn random_serial() -> Result<Vec<u8>, KeyError>;
  pub fn parse_serial(text: &str) -> Result<Vec<u8>, String>;          // hex, optional colons/spaces/0x
  pub fn create_certificate(p: &CertParams, signer: Signer) -> Result<Certificate, CreateError>;
  pub fn create_csr(subject: &SubjectInput, key: &PrivateKey, extensions: &[Extension], hash: Option<SigHash>) -> Result<Csr, CreateError>;
  pub fn create_crl(ca: &Certificate, key: &PrivateKey, entries: &[RevokedEntry], crl_number: u64, this_update: DateTime<Utc>, next_update: DateTime<Utc>, hash: Option<SigHash>) -> Result<Crl, CreateError>;
  pub fn renew_params(old: &Certificate, not_before: DateTime<Utc>, not_after: DateTime<Utc>, serial: Vec<u8>, hash: Option<SigHash>) -> CertParams;
  pub fn resign(der: &[u8], key: &PrivateKey) -> Result<Vec<u8>, CreateError>;
  pub fn csr_spki_and_subject(csr: &Csr) -> Result<(Spki, Vec<u8>), CreateError>;   // refuses a CSR whose signature isn't Valid
  ```
- **Rules:**
  - Certificate: v3 (`[0] INTEGER 2`), serial via `der_write::uint`, inner and outer signature AlgorithmIdentifier identical, issuer = **`ca.subject.der` byte for byte** (self-signed: the subject DER), validity via `encode_time`, `spki.der` verbatim, extensions `[3]` when any. Then `Certificate::from_der` and `sig::verify` with the signer's SPKI must be `Valid`, else `SelfCheck("certificate")`.
  - Refusals (`Refused`, exact text): signer can't sign → the `KeyError::CantSign` text; CA key SPKI ≠ CA cert SPKI → `"The CA's key doesn't match its certificate."`; CA without basicConstraints cA TRUE → `"{CA display name} isn't a CA certificate, so it can't sign certificates."`; CA key usage present without keyCertSign → `"{CA display name} isn't allowed to sign certificates (its key usage has no certificate signing)."`; notAfter ≤ notBefore → `"The certificate would end before it starts."`; serial not 1–20 content bytes, zero or negative → `"A serial number is 1 to 20 bytes of hex, and not zero."`.
  - `random_serial`: 16 bytes from `getrandom`, `bytes[0] = (bytes[0] & 0x7F) | 0x40`.
  - CSR: version 0, subject, SPKI, `[0]` attributes (always present, possibly empty); with extensions, one `extensionRequest` attribute. Self-check: `Csr::verify_self_signature() == Valid`. `csr_spki_and_subject` refuses with `"This request's signature doesn't verify, so it can't be signed."`.
  - CRL: v2 (`INTEGER 1`), signature alg, issuer `ca.subject.der`, thisUpdate, nextUpdate (always), `revokedCertificates` omitted when empty, entries in the given order, each with `reasonCode` (ENUMERATED) unless `Unspecified` and `invalidityDate` (GeneralizedTime) when set; `[0]` extensions: authorityKeyIdentifier (CA SKI, else `key_sha1`) and cRLNumber. Refusals: CA key mismatch as above; CA key usage present without cRLSign → `"{CA display name} isn't allowed to sign CRLs (its key usage has no CRL signing)."`; `RemoveFromCrl` never accepted (`"Remove from CRL is only for delta CRLs, which Rusty ASN.1 doesn't make."`). Self-check `sig::verify` over `Crl::tbs()`.
  - `renew_params`: `SubjectInput::Der(old.subject.der)`, `old.spki`, `old.extensions` verbatim, the given times, serial and hash.
  - `resign`: split the outer `SEQUENCE { tbs, alg, BIT STRING }` with `DerReader`; Certificate/CRL → `Certificate::from_der`/`Crl::from_der` must parse (else `Refused("This {kind} can't be read, so it can't be re-signed: {detail}.")`), the signature AlgorithmIdentifier the key makes for `sig_hash_of(tbs_signature_alg)` must equal the TBS's field byte for byte, else `Refused("The {kind}'s signature algorithm is {current name}, but this key signs with {key's algorithm name}. Choose a matching key, or edit the algorithm in the workbench first.")`; CSR → the key's algorithm with the old outer hash when the key supports it, else its default. Output keeps the TBS bytes verbatim; self-check as above.

- [ ] **Step 1: Write failing tests** (unit tests in `create.rs`, `T = 2026-06-01T00:00:00Z`):
  - `issued_chain_validates`: generate P-256 root key, self-signed root from the CA built-in (`ExtContext { issuer: None }`), RSA 2048 leaf key, leaf from TLS server built-in with CN `api.example.test` signed by `Signer::Ca { cert: &root, key: &root_key }`; then `validate(&ValidationInput { target: leaf, anchors: &TrustAnchors::new("t", vec![root]), sources: vec![], crls: vec![], ocsp: vec![], time: T, purpose: Purpose::TlsServer, hostname: Some("api.example.test".into()), revocation: RevocationMode::BestEffort, policy: Default::default() }).verdict == Verdict::Valid`; `leaf.issuer.der == root.subject.der`; with hostname `other.example.test` the verdict is not Valid.
  - `each_key_type_self_signs`: P-384, P-521, secp256k1, Ed25519 self-signed certificates parse and `verify_self_signature() == SigOutcome::Valid`.
  - `refusals_are_explained`: CA signer whose certificate has `NotCa` → the "isn't a CA certificate" text; leaf key passed as the CA key → `"The CA's key doesn't match its certificate."`; notAfter before notBefore; serial `[0x00]`.
  - `serials`: `random_serial()` is 16 bytes with `b[0] & 0xC0 == 0x40`; `parse_serial("0x1001") == [0x10,0x01]`, `parse_serial("80") == [0x00,0x80]`, `parse_serial("00")` and 21-byte input → Err.
  - `csr_round_trip`: P-256 CSR with CN `req.example.test` and a SAN → `verify_self_signature() == Valid`, `requested_extensions()` contains SAN; flipping the last signature byte makes `csr_spki_and_subject` refuse with the exact text.
  - `crl_marks_revoked`: root + leaf as above; `create_crl(&root, &root_key, &[RevokedEntry { serial: leaf.serial.clone(), date: T - 1 day, reason: KeyCompromise, invalidity_date: None }], 1, T, T + 30 days, None)` → `crl.find(&leaf.serial).unwrap().reason() == Some(RevocationReason::KeyCompromise)`, `crl.crl_number() == Some("1".into())`; validating the leaf with that CRL in `RevocationMode::Require` gives a `CertBadge::Revoked` badge on the leaf and verdict not Valid.
  - `renew_keeps_subject_key_and_extensions`: renewed leaf has the same `subject.der`, `spki.der` and `extensions` (values and criticality), a new serial and the new dates.
  - `resign_keeps_tbs`: take a generated self-signed P-256 cert, change one byte of its CN inside the TBS (same length) so the signature no longer verifies, `resign` with the same key → `verify_self_signature() == Valid` and the output's TBS bytes equal the edited TBS; re-signing an RSA-signed certificate with an Ed25519 key → the algorithm mismatch text.
- [ ] **Step 2: Run** `cargo test -p pki-core create`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): create, renew and re-sign certificates, CSRs and CRLs`

---

### Task 6: PKCS#12, PKCS#7 and the import classifier

**Depends on:** Tasks 2, 3.

**Files:**
- Create: `crates/pki-core/src/ber.rs`, `crates/pki-core/src/pkcs12.rs`, `crates/pki-core/src/pkcs7.rs`, `crates/pki-core/src/import.rs`
- Modify: `crates/pki-core/src/source.rs` (`is_pfx` → `pub(crate)`), `crates/pki-core/src/lib.rs`

**Interfaces:**
- Consumes: `DerReader`, `der_write`, `pbe::{decrypt, encrypt_pbes2, encrypt_pkcs12_3des, pkcs12_kdf, Pkcs12Hash, PBES2_ITERATIONS}`, `PrivateKey::{from_der, from_der_with_password, from_pem_block(_with_password), to_pkcs8_der}`, `pem::parse_blocks`, `source::extract`, `asn1_core::input::{decode_input, MAX_INPUT_BYTES}`.
- Produces:
  ```rust
  // ber.rs
  pub fn to_der(bytes: &[u8]) -> Result<Vec<u8>, ParseError>;
  // pkcs7.rs
  pub fn certs_only(certs: &[Arc<Certificate>]) -> Vec<u8>;           // ContentInfo(signedData), certificates sorted (DER SET OF)
  // pkcs12.rs
  pub const MAX_MAC_ITERATIONS: u32 = 10_000_000;
  #[derive(Default)] pub struct PfxContents { pub keys: Vec<(ParsedKey, Option<String>)>, pub certs: Vec<(Arc<Certificate>, Option<String>)>, pub crls: Vec<Arc<Crl>>, pub notices: Vec<String> }
  pub fn read_pfx(bytes: &[u8], password: &str) -> Result<PfxContents, KeyError>;
  pub fn write_pfx(key: Option<&PrivateKey>, certs: &[Arc<Certificate>], name: &str, password: &str, legacy: bool) -> Result<Vec<u8>, KeyError>;
  pub(crate) fn write_pfx_with(key: Option<&PrivateKey>, certs: &[Arc<Certificate>], name: &str, password: &str, legacy: bool, iterations: u32) -> Result<Vec<u8>, KeyError>;
  // import.rs
  #[derive(Default)] pub struct Imported { pub keys: Vec<(ParsedKey, Option<String>)>, pub certs: Vec<(Arc<Certificate>, Option<String>)>, pub csrs: Vec<Arc<Csr>>, pub crls: Vec<Arc<Crl>>, pub notices: Vec<String> }
  pub enum ImportOutcome { Done(Imported), NeedsPassword { what: &'static str /* "PKCS#12 file", "encrypted key" */ } }
  pub fn import_bytes(raw: &[u8], password: Option<&str>) -> Result<ImportOutcome, KeyError>;
  ```
- **Rules:**
  - `ber::to_der`: own recursive reader, depth ≤ 64, input ≤ 16 MiB: indefinite lengths become definite, constructed OCTET STRING / BIT STRING become primitive with the chunks' contents concatenated, every length minimal. It doesn't sort SETs or change any content octets. Malformed input → `ParseError { what: "BER data", … }`.
  - `read_pfx`: `to_der` on the PFX; version 3; authSafe must be `data` (a `signedData` authSafe → `Unsupported("This PKCS#12 file is protected with a public key, which Rusty ASN.1 can't open.")`). **The MAC is computed over the authSafe OCTET STRING's content octets** (the chunks concatenated, before that content is normalised), HMAC with the MAC's digest and a key from `pkcs12_kdf(…, id 3, iterations, digest len)`; iterations above `MAX_MAC_ITERATIONS` → `Unsupported("This file asks for {n} key-derivation rounds; Rusty ASN.1 stops at 10000000.")` before any work; mismatch → `WrongPassword`; PBMAC1 (`1.2.840.113549.1.5.14`) → `Unsupported("This PKCS#12 file uses PBMAC1, which Rusty ASN.1 can't check yet.")`; no MacData → read on, with the notice `"This PKCS#12 file has no integrity check (MAC)."`. Then each ContentInfo of the AuthenticatedSafe (`to_der` again): `data` → SafeContents; `encryptedData` → `pbe::decrypt` then SafeContents. Bags: keyBag, pkcs8ShroudedKeyBag (`pbe::decrypt` + `PrivateKey::from_der`), certBag x509Certificate (other cert types → notice `"A certificate of a type Rusty ASN.1 can't read was skipped."`), crlBag x509CRL, safeContentsBag (nested, depth ≤ 4), secretBag (notice `"A secret stored in the file was skipped."`). friendlyName (BMPString) becomes the item's name; localKeyId isn't needed (keys are matched by SPKI).
  - `write_pfx`: certificates in one `encryptedData` SafeContents, the key in a `data` SafeContents as pkcs8ShroudedKeyBag; leaf cert bag and key bag carry friendlyName `name` and localKeyId = SHA-1 of the leaf certificate DER; modern: PBES2 (`encrypt_pbes2`, iterations) for both, MAC HMAC-SHA256, 8-byte salt, same iterations; legacy: `encrypt_pkcs12_3des` for both, MAC SHA-1, 2048 iterations. Passwords go to PBES2 as UTF-8 bytes and to the PKCS#12 KDF as BMPString (as OpenSSL does).
  - `pkcs7::certs_only`: SignedData version 1, empty digestAlgorithms, encapContentInfo `data` without content, `[0]` certificates (`set_of`, sorted), empty signerInfos.
  - `import_bytes`: over 16 MiB → `Unreadable("the file is larger than 16 MiB")`; PEM text → each block: key labels through `PrivateKey::from_pem_block` (an encrypted one with no password → `NeedsPassword { what: "encrypted key" }`), everything else collected and passed to `source::extract`; otherwise DER (or Base64/hex via `decode_input`): a PFX (`source::is_pfx`) → `NeedsPassword { what: "PKCS#12 file" }` without a password, else `read_pfx`; an `EncryptedPrivateKeyInfo` → as an encrypted key; a private key → key; else `source::extract`, whose `problems` become notices. Nothing found → `Unreadable("nothing Rusty ASN.1 can import was found")`.

- [ ] **Step 1: Write failing tests** (unit tests; raw bytes with `std::fs::read`):
  - `reads_windows_sample_pfx`: `assets/samples/PKCS12.pfx` with `"test"` → 1 key (`describe() == "RSA 1024"`), 1 certificate, the key's SPKI equals the certificate's SPKI.
  - `reads_openssl_modern_pfx`: `m3/int.p12` → 1 key with SPKI == `int.pem`'s, certificates `int` and `root`, the `int` cert's name `Some("Rusty Test Issuing CA")`.
  - `reads_openssl_legacy_pfx`: `m3/int-legacy.p12` and `m3/int-3des.p12` → same contents.
  - `nomac_pfx_imports_with_notice`: `m3/int-nomac.p12` → contents plus the no-MAC notice.
  - `certs_only_pfx`: `m3/certs-only.p12` → 0 keys, 2 certificates.
  - `wrong_pfx_password_is_explained`: `int.p12` with `"nope"` → `Err(KeyError::WrongPassword)`.
  - `pbmac1_is_named`: `m3/int-pbmac1.p12` → the PBMAC1 message.
  - `refuses_excessive_mac_iterations`: `int.p12` with the MacData iteration INTEGER replaced (re-encoded with `der_write`) by 2,000,000,000 → the rounds message in under 1 s.
  - `reads_ber_indefinite_pfx`: a test helper rewrites `int.p12` so the outer PFX SEQUENCE, the authSafe ContentInfo and its `[0]` use indefinite lengths and the authSafe OCTET STRING is constructed in two chunks → same contents as the DER file (the MAC still verifies).
  - `pfx_round_trip`: `write_pfx_with(Some(&key), &[leaf, root], "leaf", "pw", false, 2048)` and with `legacy = true` → `read_pfx(…, "pw")` gives the key (same SPKI), both certificates and the name `"leaf"`; `write_pfx` (public, 600,000 iterations) once.
  - `pkcs7_round_trip`: `certs_only(&[leaf, int, root])` → `source::extract` finds the 3 certificates (in sorted order), all `in_pkcs7`.
  - `import_classifies_everything`: `bundle.pem` → 4 certs; `m3/p256.key` → 1 key; `m3/p256-enc-aes256.key` without password → `NeedsPassword { what: "encrypted key" }`, with `"rusty-test"` → 1 key; `m3/int.p12` without password → `NeedsPassword { what: "PKCS#12 file" }`; `int.crl` → 1 CRL; `req.csr` → 1 CSR; `chain.p7b` → 3 certs; random bytes → `Unreadable`.
  - `ber_to_der_never_panics`: every prefix and single-byte flip of the indefinite `int.p12` → `Ok` or `Err`.
- [ ] **Step 2: Run** `cargo test -p pki-core ber pkcs12 pkcs7 import`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): PKCS#12 read/write, PKCS#7 bundles and the import classifier`

---

### Task 7: Workspace store: folder, metadata, scan, links

**Depends on:** Tasks 2, 4.

**Files:**
- Create: `crates/pki-core/src/workspace/{mod.rs,meta.rs,files.rs,scan.rs}`
- Modify: `crates/pki-core/src/lib.rs`

**Interfaces:**
- Consumes: `PrivateKey::{from_der, from_pem_block}`, `KeyFormat`, `pem::parse_blocks`, `source::extract`, `asn1_core::input::{decode_input, MAX_INPUT_BYTES}`, `spec::Template::from_json`, `Certificate`, `Crl`, `Csr`, `Spki::sha256`, `CertPool`, `sig::verify`.
- Produces (`workspace/mod.rs`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)] pub struct ItemId(pub [u8; 32]);
  impl ItemId { pub fn hex(&self) -> String; pub fn from_hex(s: &str) -> Option<ItemId>; }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct WsFile { pub path: PathBuf /* relative to root */, pub index: usize, pub objects_in_file: usize }
  pub enum KeyState { Ready(Arc<PrivateKey>), Locked }
  pub struct WsKey { pub id: ItemId, pub file: WsFile, pub state: KeyState, pub format: KeyFormat, pub spki: Option<Spki>, pub kind_label: String /* PrivateKey::describe or "Encrypted key" */, pub mode: Option<u32> }
  pub struct WsCert { pub id: ItemId, pub file: WsFile, pub cert: Arc<Certificate>, pub key: Option<ItemId> }
  pub struct WsCsr { pub id: ItemId, pub file: WsFile, pub csr: Arc<Csr>, pub key: Option<ItemId> }
  pub struct WsCrl { pub id: ItemId, pub file: WsFile, pub crl: Arc<Crl>, pub issuer: Option<ItemId> }
  pub struct WsTemplate { pub path: PathBuf, pub template: Template }
  pub struct Workspace { pub root: PathBuf, pub meta: Meta, pub keys: Vec<WsKey>, pub certs: Vec<WsCert>, pub requests: Vec<WsCsr>, pub crls: Vec<WsCrl>, pub templates: Vec<WsTemplate>, pub generation: u64, /* private: scan cache */ }
  #[derive(Debug, thiserror::Error)]
  pub enum WorkspaceError { #[error("{0}")] Io(String), #[error("{0}")] Refused(String), #[error(transparent)] Create(#[from] CreateError), #[error(transparent)] Key(#[from] KeyError) }
  pub const SUBFOLDERS: [&str; 5] = ["keys", "certs", "requests", "crls", "templates"];
  impl Workspace {
      pub fn open(root: &Path) -> Result<(Workspace, Vec<String>), WorkspaceError>;   // creates missing subfolders and workspace.json
      pub fn rescan(&mut self) -> Vec<String>;                                          // notices; bumps generation when anything changed
      pub fn name(&self) -> String;                                                     // folder name
      pub fn display_name(&self, id: &ItemId) -> String;                                // meta name, else a default (below)
      pub fn comment(&self, id: &ItemId) -> &str;
      pub fn created(&self, id: &ItemId) -> Option<DateTime<Utc>>;
      pub fn key(&self, id: &ItemId) -> Option<&WsKey>; pub fn cert(&self, id: &ItemId) -> Option<&WsCert>; /* csr, crl likewise */
      pub fn key_for_spki(&self, spki: &Spki) -> Option<&WsKey>;
      pub fn used_by(&self, key: &ItemId) -> (Vec<ItemId>, Vec<ItemId>, Vec<ItemId>);   // certs, requests, CRLs
      pub fn signing_cas(&self) -> Vec<ItemId>;          // certs with cA TRUE whose key is Ready and can sign
      pub fn cert_pool(&self) -> CertPool;               // label "workspace {name}"
      pub fn crl_list(&self) -> Vec<Arc<Crl>>;
      pub fn trusted_cas(&self) -> Vec<Arc<Certificate>>;
      pub fn is_trusted(&self, cert: &ItemId) -> bool;
      pub fn unlock(&mut self, key: &ItemId, password: &str) -> Result<(), WorkspaceError>;   // session only, the file stays encrypted
      pub fn set_name(&mut self, id: &ItemId, name: &str) -> Result<(), WorkspaceError>;
      pub fn set_comment(&mut self, id: &ItemId, comment: &str) -> Result<(), WorkspaceError>;
      pub fn abs_path(&self, file: &WsFile) -> PathBuf;
  }
  ```
- Produces (`workspace/meta.rs`), serialised as `workspace.json`:
  ```rust
  #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)] #[serde(default)]
  pub struct Meta { pub version: u32 /* 1 */, pub items: BTreeMap<String, ItemMeta>, pub trusted: BTreeSet<String>, pub cas: BTreeMap<String, CaState> }
  #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)] #[serde(default)]
  pub struct ItemMeta { pub name: String, pub comment: String, pub created: Option<DateTime<Utc>> }
  #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)] #[serde(default)]
  pub struct CaState { pub crl_number: u64, pub revoked: Vec<Revocation> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct Revocation { pub serial: String /* hex, the certificate's serial bytes */, pub date: DateTime<Utc>, pub reason: String /* RFC 5280 name, "keyCompromise" */, pub invalidity_date: Option<DateTime<Utc>> }
  pub fn ca_id(cert: &Certificate) -> String;   // hex SHA-256(subject DER ‖ SPKI DER)
  ```
  (`chrono`'s `serde` feature: add `features = ["serde"]` to pki-core's chrono dependency.)
- Produces (`workspace/files.rs`):
  ```rust
  pub fn slug(name: &str) -> String;     // lowercase ASCII letters/digits and . _ - kept, other runs → "-", trimmed, ≤ 64 chars, empty → "item"
  pub fn write_new(root: &Path, sub: &str, name: &str, ext: &str, contents: &[u8], private: bool) -> Result<PathBuf, WorkspaceError>;  // relative path
  pub fn delete_file(root: &Path, rel: &Path) -> Result<(), WorkspaceError>;
  pub(crate) fn save_meta(root: &Path, meta: &Meta) -> Result<(), WorkspaceError>;   // temp + fsync + rename
  ```
- **Rules:**
  - **Scan** (`open`/`rescan`): regular files (symlinks followed to files only) directly inside the five subfolders, names starting with `.` skipped, at most 10,000 per folder (notice `"Only the first 10000 files in {folder}/ were read."`), files over 16 MiB skipped (notice `"{file} is larger than 16 MiB and was skipped."`), unreadable files noticed (`"{file} couldn't be read: {io error}."`), non-UTF-8 names handled with `to_string_lossy` in notices. Unchanged files (same length and mtime) aren't parsed again. Content decides the kind, not the folder: PEM files → private-key blocks via `PrivateKey::from_pem_block` (`Encrypted` → `KeyState::Locked`, format `EncryptedPkcs8`/`EncryptedPem`), other blocks concatenated into `source::extract`; non-PEM → `PrivateKey::from_der`, else `decode_input` + `extract`. `templates/*.json` → `Template::from_json`. A file in which nothing is found gets `"{file}: nothing Rusty ASN.1 can read was found."` (folds M2 F-i), and `extract` problems become `"{file}: {problem}"`. Duplicate objects (same id) are listed once (first path in sorted order).
  - **Ids**: cert/CSR/CRL → SHA-256 of the DER; key → `spki.sha256()` when the SPKI is known, else SHA-256 of the file bytes.
  - **Links** are recomputed every scan: `WsCert.key`/`WsCsr.key` = the key whose SPKI DER equals theirs; `WsCrl.issuer` = a certificate whose subject `matches` the CRL issuer and whose SPKI verifies the CRL signature (`sig::verify`, at most 16 candidates).
  - **Metadata**: `workspace.json` missing → defaults (written on open); unreadable JSON → open fails with `"workspace.json can't be read: {error}. Fix or remove it, then open the workspace again."` (never overwritten). Entries in `items`/`trusted` whose id no longer exists, and `cas` entries no certificate has, are removed from memory with one notice each: `"Names and comments of 1 item whose file is gone were removed."` / `"Names and comments of {n} items whose files are gone were removed."`, and `"Revocation records of 1 CA whose certificate is gone were removed."` / `"Revocation records of {n} CAs whose certificates are gone were removed."`. `workspace.json` is written only by a metadata change.
  - **Default names** (no metadata): key → file stem; cert → `display_name()`; CSR → subject CN, else `subject.display()`; CRL → `"CRL from {issuer CN or DN}"`; template → its `name`.
  - **Writes**: `write_new` creates `sub/` (0700 for `keys/` on Unix), then `{slug(name)}{ext}`, `{slug}-2{ext}`, … with `OpenOptions::create_new(true)` (mode 0600 when `private`, Unix), `write_all`, `sync_all`; a partial file it created is removed on error; it never opens an existing file for writing.
  - **Permissions**: `WsKey.mode` is the Unix permission bits (None elsewhere); a key file readable by group or others gets the notice `"{file} can be read by other users. Rusty ASN.1 keeps key files owner-only (0600)."`.

- [ ] **Step 1: Write failing tests** (unit tests in `workspace/*`, each in a `tempfile::tempdir()`; items created by copying fixtures, keys via `PrivateKey::generate(P256)` + `storage_pem`):
  - `open_creates_layout`: empty dir → subfolders exist, `workspace.json` parses to `Meta { version: 1, .. }`, no notices.
  - `scan_classifies_by_content`: copy `root.pem` to `certs/`, `int.crl` to `crls/`, `req.csr` to `requests/`, a generated key PEM to `keys/a.pem`, `bundle.pem` to `certs/bundle.pem` → certs = root, leaf, int (3, deduplicated), 1 CRL with `issuer` = int's id, 1 CSR, 1 key; `bundle.pem` items have `objects_in_file == 4`.
  - `links_by_public_key`: copy `int.pem` and `int.key` → `certs[int].key == Some(key id)` and `used_by(key).0 == [int id]`; `used_by(key).2` contains `int.crl`'s id when it's present.
  - `rescan_survives_outside_edits`: after a first scan: delete a cert file, add a garbage file, a 20 MB file, an encrypted key (`m3/p256-enc-aes256.key`), a symlink to `root.pem` (Unix), a file named with invalid UTF-8 (Unix), and a file with mode 000 (Unix, skipped when running as root) → `rescan()` returns notices for the garbage file, the large file and the unreadable file, the locked key is listed with `KeyState::Locked`, the symlinked cert is listed, `generation` increased, no panic.
  - `rename_outside_keeps_metadata`: `set_name(root id, "My root")`, rename `certs/root.pem` to `certs/other.pem` outside, `rescan` → `display_name(root id) == "My root"`.
  - `missing_files_drop_metadata_with_notice`: `set_comment` on a cert, delete its file, rescan → the notice `"Names and comments of 1 item whose file is gone were removed."`; `workspace.json` on disk still has the entry until the next `set_name` on another item, after which it's gone.
  - `new_files_never_overwrite`: create `keys/api.pem` with known bytes outside; `write_new(root, "keys", "api", ".pem", b"x", true)` returns `keys/api-2.pem`; `keys/api.pem` bytes unchanged; `slug("Api Example/Prod*") == "api-example-prod"`.
  - `key_files_are_owner_only` (Unix): `write_new(…, private = true)` → mode `0o600`, `keys/` → `0o700`; a key file chmod 0644 outside → the "can be read by other users" notice.
  - `unreadable_meta_is_not_overwritten`: `workspace.json` containing `{` → `open` returns the error text, and the file still contains `{`.
  - `unlock_is_session_only`: a locked key, `unlock(id, "rusty-test")` → `KeyState::Ready`, the file's bytes unchanged; wrong password → `WorkspaceError::Key(KeyError::WrongPassword)`.
- [ ] **Step 2: Run** `cargo test -p pki-core workspace`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): workspace folder, metadata, scanning and links`

---

### Task 8: Workspace operations

**Depends on:** Tasks 5, 6, 7.

**Files:**
- Create: `crates/pki-core/src/workspace/ops.rs`
- Modify: `crates/pki-core/src/workspace/mod.rs`

**Interfaces:**
- Consumes: Task 5 (`create_*`, `renew_params`, `random_serial`, `csr_spki_and_subject`), Task 6 (`import::Imported`, `write_pfx`, `pkcs7::certs_only`), Task 7 (store, `write_new`, `save_meta`, `ca_id`), `spec::{SubjectInput, ExtensionSpec, ExtContext, encode_extensions, ValiditySpec, Template}`, `pem::encode`.
- Produces:
  ```rust
  pub struct RequestInput { pub name: String, pub key: ItemId, pub subject: SubjectInput, pub extensions: ExtensionSpec, pub hash: Option<SigHash> }
  pub enum IssueSubjectKey { Key(ItemId), Request { csr: ItemId, use_request_extensions: bool } }
  pub struct IssueInput { pub name: String, pub from: IssueSubjectKey, pub subject: SubjectInput, pub extensions: ExtensionSpec, pub validity: ValiditySpec, pub start: DateTime<Utc>, pub signer: Option<ItemId> /* None: self-signed */, pub hash: Option<SigHash>, pub serial: Option<Vec<u8>> /* None: random */ }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum ExportFormat { Pem, Der, PemChain, Pkcs7, Pkcs12 { legacy: bool }, KeyPem, KeyDer, KeyEncrypted, PublicKeyPem, PublicKeyDer }
  impl ExportFormat { pub fn label(self) -> &'static str; pub fn extension(self) -> &'static str; pub fn needs_password(self) -> bool; pub fn is_private(self) -> bool; }
  pub struct ImportSummary { pub added: usize, pub duplicates: usize, pub notices: Vec<String> }
  impl Workspace {
      pub fn add_key(&mut self, name: &str, key: PrivateKey, now: DateTime<Utc>) -> Result<ItemId, WorkspaceError>;
      pub fn create_request(&mut self, input: &RequestInput, now: DateTime<Utc>) -> Result<ItemId, WorkspaceError>;
      pub fn issue(&mut self, input: &IssueInput, now: DateTime<Utc>) -> Result<ItemId, WorkspaceError>;
      pub fn renew(&mut self, cert: &ItemId, validity: &ValiditySpec, start: DateTime<Utc>, now: DateTime<Utc>) -> Result<ItemId, WorkspaceError>;
      pub fn issuer_of(&self, cert: &ItemId) -> Option<ItemId>;        // workspace CA whose subject matches and whose key verifies the signature
      pub fn revocation(&self, cert: &ItemId) -> Option<&Revocation>;
      pub fn revoke(&mut self, cert: &ItemId, reason: RevocationReason, date: DateTime<Utc>) -> Result<(), WorkspaceError>;
      pub fn unrevoke(&mut self, cert: &ItemId) -> Result<(), WorkspaceError>;
      pub fn generate_crl(&mut self, ca: &ItemId, next_update_days: u32, hash: Option<SigHash>, now: DateTime<Utc>) -> Result<ItemId, WorkspaceError>;
      pub fn import(&mut self, imported: Imported, now: DateTime<Utc>) -> Result<ImportSummary, WorkspaceError>;
      pub fn chain_of(&self, cert: &ItemId) -> Vec<Arc<Certificate>>;  // leaf first, via issuer_of, ≤ 16, stops at self-issued
      pub fn export(&self, id: &ItemId, format: ExportFormat, password: Option<&str>) -> Result<Vec<u8>, WorkspaceError>;
      pub fn set_trusted(&mut self, cert: &ItemId, trusted: bool) -> Result<(), WorkspaceError>;
      pub fn delete(&mut self, id: &ItemId) -> Result<(), WorkspaceError>;
      pub fn save_template(&mut self, template: &Template, existing: Option<&Path>) -> Result<PathBuf, WorkspaceError>;
      pub fn delete_template(&mut self, path: &Path) -> Result<(), WorkspaceError>;
  }
  ```
- **Rules:**
  - Every operation that creates an object writes it with `write_new` (`keys/` private; PEM via `storage_pem` or `pem::encode`), records `ItemMeta { name, comment: "", created: Some(now) }`, saves `workspace.json`, then calls `rescan` so the in-memory lists include it, and returns the new id. Names are trimmed; empty → `Refused("Enter a name.")`.
  - `issue`: subject key from `Key(id)` (its SPKI; the key needn't be able to sign unless self-signed) or `Request` (`csr_spki_and_subject`, the CSR's subject used when `input.subject` is `Der` of it; with `use_request_extensions`, the request's extensions are added after the form's, skipping any OID the form already sets). Validity via `input.validity.range(input.start)`. Extensions via `encode_extensions` with `ExtContext { subject_cn: spec::common_name(&input.subject), subject_spki, issuer }`. Signer `None` → self-signed with the subject key (must be `Ready` and able to sign: `Refused("Self-signed certificates need the private key. Choose a key from this workspace.")`); `Some(ca)` → the CA cert and its `Ready` key (`Refused("The private key of {CA name} isn't in this workspace (or is locked).")`). **Duplicate serial**: any workspace certificate whose issuer `matches` the CA's subject and whose serial (leading zeros stripped) equals the new one → `Refused("{CA name} already issued serial {colon hex}. Choose another serial number.")`. A self-signed certificate with cA TRUE is added to `meta.trusted`.
  - `renew`: issuer = `issuer_of(cert)` (or self-signed when self-issued and its key is in the workspace), else `Refused("The issuer of {name} and its key must be in this workspace to renew it.")`; `renew_params` with a random serial and the same hash as the old signature when supported; name `"{old name} (renewed)"`.
  - `revoke`: `issuer_of(cert)` required (`Refused("The CA that issued {name} isn't in this workspace.")`); a certificate already revoked → `Refused("{name} is already revoked.")`; adds a `Revocation` to `cas[ca_id(issuer)]`; `unrevoke` removes it.
  - `generate_crl`: the CA's `Ready` key; `crl_number` incremented first and saved with the CRL; entries = the CA's revocations in order; `this_update = now`, `next_update = now + days` (`days` 1–3650, else `Refused("Choose a next update between 1 and 3650 days.")`); file `crls/{ca slug}-crl-{number}.pem`, name `"CRL {number} from {CA name}"`.
  - `import`: keys via `add_key`-like writes (`storage_pem`), certs/CSRs/CRLs as PEM in their folders; objects whose id is already present are counted as duplicates, not written; names from the PKCS#12 friendlyName when present; `notices` passed through. The source file is never modified.
  - `export`: Pem/Der of the item (certificate, CSR, CRL); PemChain = `chain_of` as concatenated PEM; Pkcs7 = `certs_only(chain_of)`; Pkcs12 = `write_pfx(key of the cert if Ready, chain_of, display name, password, legacy)` (no key → still allowed, certificates only); KeyPem/KeyDer = PKCS#8 (`to_pkcs8_der`); KeyEncrypted = `to_encrypted_pkcs8_der` as `ENCRYPTED PRIVATE KEY` PEM; PublicKeyPem/Der = SPKI. A format that doesn't apply to the item → `Refused("This item can't be exported as {label}.")`; `needs_password` formats with an empty or missing password → `Refused("Enter a password.")`. Labels: `"PEM"`, `"DER"`, `"PEM with chain"`, `"PKCS#7 (.p7b)"`, `"PKCS#12 (.p12)"`, `"PKCS#12, compatible with older systems"`, `"Private key (PKCS#8 PEM)"`, `"Private key (PKCS#8 DER)"`, `"Encrypted private key (PKCS#8 PEM)"`, `"Public key (PEM)"`, `"Public key (DER)"`. Extensions `.pem`, `.der`, `.pem`, `.p7b`, `.p12`, `.p12`, `.key.pem`, `.key.der`, `.key.pem`, `.pub.pem`, `.pub.der`.
  - `delete`: refuses a file with `objects_in_file > 1` (`Refused("{file} holds {n} items. Remove this one in the workbench, or delete the file yourself.")`); otherwise deletes the file, removes its metadata, saves, rescans. Confirmation is the app's job.

- [ ] **Step 1: Write failing tests** (unit tests in `ops.rs`, temp workspace, `T = 2026-06-01`):
  - `issue_self_signed_ca_and_leaf`: `add_key("root", P256)`, `issue` self-signed from the CA built-in (`SubjectInput::Rows([CN=Test Root])`) → `certs/test-root.pem` exists, `is_trusted(root)`, `certs[root].key == Some(root key)`; `add_key("api", Rsa(2048))`, `issue` signed by root from TLS server with CN `api.example.test` → `issuer_of(leaf) == Some(root)` and `chain_of(leaf) == [leaf, root]`.
  - `issue_from_request`: import `req.csr` (`import_bytes` + `import`), `issue { from: Request { csr, use_request_extensions: true }, subject: SubjectInput::Der(csr.subject.der) }` signed by root → the cert's `subject.der == csr.subject.der`, its SPKI equals the CSR's, and its SAN contains `DNS:req.example.test`.
  - `duplicate_serial_refused`: issue twice under root with `serial: Some(vec![0x10, 0x01])` → second returns the "already issued serial 10:01" text and writes nothing.
  - `revoke_and_crl`: revoke the leaf (`KeyCompromise`, `T`) → `revocation(leaf)` is `Some`; `generate_crl(root, 30, None, T)` → a CRL item named `"CRL 1 from Test Root"` that `find`s the leaf serial; a second CRL is number 2; `unrevoke` then a third CRL has no entries.
  - `renew_writes_new_cert`: `renew(leaf, 365 days, T, T)` → a new item named `"api.example.test (renewed)"`, same SPKI and subject DER, different serial; the old one remains.
  - `import_pfx_matches_key`: import `m3/int.p12` with `"rusty-test"` → 1 key, 2 certs, `certs[int].key` set, names from friendlyName; importing again → `added == 0, duplicates == 3`.
  - `exports`: leaf `Pem` parses back to the same DER; `PemChain` has 2 blocks; `Pkcs7` extracts 2 certs; `Pkcs12 { legacy: true }` with `"pw"` reads back (`read_pfx`) with the key; key `KeyEncrypted` with `"pw"` decrypts to the same SPKI; `PublicKeyDer` equals the SPKI DER; `Pkcs12` without password → `"Enter a password."`; a CRL as `KeyPem` → `"This item can't be exported as Private key (PKCS#8 PEM)."`.
  - `delete_refuses_shared_files`: copy `bundle.pem` into `certs/`, `delete(root id)` → the "holds 4 items" text; delete a single-object cert → file gone, item gone.
  - `templates_saved_and_rescanned`: `save_template` of a copy of TLS server named `"Web"` → `templates/web.json`, listed after rescan; `delete_template` removes it.
- [ ] **Step 2: Run** `cargo test -p pki-core workspace::ops`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p pki-core`, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): workspace operations: keys, requests, issuing, renewal, revocation, CRLs, import, export`

---

### Task 9: Cross-check generated artefacts with the openssl CLI

**Depends on:** Task 8.

**Files:**
- Create: `crates/pki-core/tests/openssl_m3.rs`

**Interfaces:**
- Consumes: the public pki-core API only (`workspace::*`, `privkey::*`, `create::*`, `validate::*`). Finds `openssl` like `tests/openssl_crosscheck.rs` (`OPENSSL` env var or `PATH`), requires 3.4 or later, and prints a note and passes when it's missing.

**Behaviour:** In a temp workspace at `T = 2026-06-01`: keys of every generation type (RSA 2048 only, for time), a P-384 self-signed CA from the CA built-in, a leaf per key type signed by it from TLS server (CN `good.example.test`), one CSR per key type, a revocation of the RSA leaf and a CRL. Everything is exported to files with `Workspace::export`.

- [ ] **Step 1: Write the test** `#[test] fn agrees_with_openssl_on_generated_artifacts()`, asserting exit status 0 for each of:
  - `openssl pkey -in {key}.key.pem -noout` for every key; `openssl pkey -in {key}.enc.pem -passin pass:pw -noout` for an encrypted export;
  - `openssl req -verify -noout -in {csr}.pem` for every CSR;
  - `openssl verify -attime 1780272000 -purpose sslserver -verify_hostname good.example.test -CAfile ca.pem {leaf}.pem` for every non-revoked leaf;
  - `openssl verify -attime 1780272000 -crl_check -CRLfile crl.pem -CAfile ca.pem rsa-leaf.pem` exits **non-zero** (revoked), and the same command for the P-256 leaf exits 0;
  - `openssl crl -in crl.pem -CAfile ca.pem -verify -noout`;
  - `openssl pkcs12 -in leaf.p12 -passin pass:pw -noout` (modern) and the same for the legacy export (3DES works in OpenSSL's default provider);
  - `openssl pkcs7 -inform DER -in chain.p7b -print_certs -noout`;
  - and for every case, our own validation of the same leaf (`RevocationMode::Require` with the CRL) agrees: `(verdict == Valid) == openssl_ok`, reporting both outputs on disagreement.
- [ ] **Step 2: Run** `cargo test -p pki-core --test openssl_m3 -- --nocapture`. Expected: PASS with openssl present; `OPENSSL=/nonexistent cargo test -p pki-core --test openssl_m3` prints the skip note and passes.
- [ ] **Step 3: Commit** `test(pki): openssl accepts the keys, requests, certificates, CRLs and bundles we create`

---

### Task 10: Workspace in the app: switcher, screens, import, export, delete

**Depends on:** Task 8.

**Files:**
- Create: `app/src/workspace/{mod.rs,transfer.rs,keys_view.rs,new_item.rs,forms.rs,requests_view.rs,crls_view.rs,templates_view.rs}` (screen modules as stubs, see Interfaces), `app/tests/common/mod.rs`, `app/tests/ws_app.rs`
- Modify: `app/src/lib.rs`, `app/src/app.rs`, `app/src/shell.rs`, `app/src/commands.rs`, `app/src/state/settings.rs`, `app/src/state/mod.rs`, `app/src/pki/detail.rs` (PKCS#12 view button), `app/src/pki/mod.rs`, `app/tests/pki.rs` (`sidebar_has_certificates_and_validate`), `app/tests/smoke.rs` (sidebar clicks if affected), `app/tests/snapshots/*.png` (regenerated)

**Interfaces:**
- Consumes: `pki_core::workspace::*`, `pki_core::import::{import_bytes, ImportOutcome}`, `read_capped`, `write_file_atomic`, `spawn`/`Job`/`JobRunner`, `app.now()`, `escape_text`, `problem_lines`/`show_problem_lines`.
- Produces:
  - `Screen::{Keys, Requests, Crls, Templates}`; sidebar order Workbench, Keys, Certificates, Requests, CRLs, Templates, Validate, Tools, Settings (mockup 24), icons `nav-keys`, `nav-requests`, `nav-crls`, `nav-templates`.
  - `RustyApp.ws: crate::workspace::WsState`:
    ```rust
    pub struct WsState {
        pub open: Option<pki_core::workspace::Workspace>,
        pub keys: keys_view::KeysState, pub new_item: Option<new_item::NewItemState>,
        pub requests: requests_view::RequestsState, pub crls: crls_view::CrlsState, pub templates: templates_view::TemplatesState,
        pub transfer: transfer::TransferState,
        pub was_focused: Option<bool>,
    }
    ```
    Each screen module starts as `#[derive(Default)] pub struct …State {}` plus `pub fn show(ui: &mut egui::Ui, app: &mut RustyApp)` drawing the heading and, without a workspace, `workspace::empty_state`. `new_item` also has `pub enum NewItemMode { Certificate, Request }`, `pub struct NewItemState {}` and `pub fn open(app: &mut RustyApp, mode: NewItemMode)` (switches to Certificates or Requests; Task 12 fills it); `keys_view` has `pub fn open_new_key(app: &mut RustyApp)` (switches to Keys; Task 11 fills it); `crls_view` has `pub fn open_generate(app: &mut RustyApp)`.
  - `crate::workspace`:
    ```rust
    pub fn open_at(app: &mut RustyApp, dir: &Path) -> bool;      // opens or makes a workspace; toasts notices; updates recent/last
    pub fn create_at(app: &mut RustyApp, dir: &Path) -> bool;    // refuses an existing non-empty folder
    pub fn close(app: &mut RustyApp);
    pub fn rescan(app: &mut RustyApp);
    pub fn check_focus(app: &mut RustyApp, ctx: &egui::Context);  // rescans when focus comes back
    pub fn status_text(app: &RustyApp) -> Option<String>;
    pub fn switcher(ui: &mut egui::Ui, app: &mut RustyApp);
    pub fn empty_state(ui: &mut egui::Ui, app: &mut RustyApp);
    pub fn key_notice(ui: &mut egui::Ui, app: &mut RustyApp);    // the one-time notice row
    ```
  - `crate::workspace::transfer`:
    ```rust
    pub fn import_dialog(app: &mut RustyApp);                                     // rfd pick → import_path
    pub fn import_path(app: &mut RustyApp, path: &Path);
    pub fn import_bytes(app: &mut RustyApp, name: String, raw: Vec<u8>);          // shared by the dialog, drops and the PKCS#12 view
    pub fn submit_password(app: &mut RustyApp, password: &str);
    pub fn open_export(app: &mut RustyApp, id: ItemId);
    pub fn export_to(app: &mut RustyApp, id: ItemId, format: ExportFormat, password: Option<&str>, path: &Path) -> Result<(), String>;
    pub fn confirm_delete(app: &mut RustyApp, id: ItemId);                       // opens the modal
    pub fn delete_confirmed(app: &mut RustyApp);
    pub fn show_dialogs(ui_ctx: &egui::Context, app: &mut RustyApp);            // password prompt, export panel, delete modal
    ```
  - `Settings.workspaces: WorkspacePrefs`, `#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)] #[serde(default)] pub struct WorkspacePrefs { pub recent: Vec<PathBuf>, pub last: Option<PathBuf>, pub key_notice_seen: bool }` (recent capped at 10, most recent first).
  - Commands (registry, after `export-report`, before `quit`; `COMMANDS` grows from 26 to 39): `keys` "Keys" (`nav-keys`), `requests` "Requests" (`nav-requests`), `crls` "CRLs" (`nav-crls`), `templates` "Templates" (`nav-templates`), `new-workspace` "New workspace" (`plus`), `open-workspace` "Open workspace" (`open`), `close-workspace` "Close workspace" (`close`), `import-into-workspace` "Import into workspace" (`import`), `new-key` "New key" (`generate-key`), `new-certificate` "New certificate" (`new-file`), `new-request` "New request" (`nav-requests`), `generate-crl` "Generate CRL" (`nav-crls`), `resign` "Re-sign with workspace key" (`sign`; Task 15 fills it, a no-op until then). Workspace commands are `enabled` only with a workspace open (`resign` also needs a workbench tab: Task 15 refines).
- `common/mod.rs` (tests): `harness()`, `harness_in(config_dir)`, `fixture(name)`, `sample(name)`, `t(date)`, `has(h, label)`, `click_last(h, label)` (the non-sidebar button, M2 ruling P1), `light(h)`, and `with_workspace(h) -> PathBuf` (temp dir, `workspace::open_at`, `clock = t("2026-06-01")`).

**Behaviour:**
- **Switcher** (top of the sidebar, mockup 24): small weak label `Workspace`, the workspace's folder name or `None`, chevron; its menu lists recent workspaces (folder name, full path as tooltip; a missing folder is removed with the toast `"{path} is no longer there and was removed from the list."`), then `New workspace…` (rfd save dialog naming a new folder → `create_at`), `Open workspace…` (rfd pick folder → `open_at`), `Close workspace` (when one is open).
- `open_at` on a folder without `workspace.json` makes it a workspace (subfolders created, files untouched) with the toast `"{name} is now a workspace."`; notices from `open`/`rescan` are toasted (escaped; at most 3, then `"…and {n} more."`); failure toasts the error. `create_at` on an existing non-empty folder → toast `"{path} isn't empty. Choose a new folder, or use Open workspace…"`. The last workspace reopens at start-up (`RustyApp::new` only, not `new_for_test`) when its folder exists.
- **Rescan** when the window regains focus (`ctx.input(|i| i.viewport().focused)` going from `Some(false)` to `Some(true)`) and after each operation.
- **One-time notice** on the Keys screen while `!key_notice_seen` (mockup 24): info icon, `Private keys are stored unencrypted, with file permissions 0600.`, button `Got it` (sets the flag, saves settings).
- **Empty state** (workspace screens without a workspace): `empty-workspace` illustration, title `No workspace open`, body `A workspace is a folder that holds your keys, certificates, requests, CRLs and templates as files.`, buttons `New workspace…` and `Open workspace…`, and the recent list.
- **Status bar** on Keys, Certificates (with a workspace), Requests, CRLs, Templates: `{path} · {n} keys · {n} certificates · {n} requests · {n} CRLs` (singular `1 key`, `1 certificate`, `1 request`, `1 CRL`), the home folder shown as `~` (`directories::BaseDirs`). Certificates without a workspace keeps the M2 text.
- **Import…**: `import_bytes` runs `pki_core::import::import_bytes` on a `Job`; `NeedsPassword { what }` opens a modal `Password for {file}` with body `This {what} is protected by a password.`, a password field (masked), `Import` / `Cancel`, and after a wrong password the crimson line `The password is wrong, or the file is damaged.` with the field cleared. Then `Workspace::import` and the toast `Imported {n} items from {file}.` (`1 item`), plus ` {d} were already in the workspace.` when `duplicates > 0`, plus notices. Without a workspace: toast `Open a workspace first, then import.`. Files dropped on a workspace screen are imported; elsewhere drops keep their M1/M2 behaviour. The workbench PKCS#12 view (M2 `show_pkcs12`) gains a button `Import into workspace…` (enabled with a workspace open) that imports the tab's bytes.
- **Export… panel** (right side panel, 380 pt): title `Export {name}`, radio list of the formats that apply to the item (certificate: Pem, Der, PemChain, Pkcs7, Pkcs12, Pkcs12 legacy; key: KeyPem, KeyDer, KeyEncrypted, PublicKeyPem, PublicKeyDer; CSR/CRL: Pem, Der), password + `Confirm password` fields when `needs_password` (mismatch → `The passwords don't match.`; a note under PKCS#12 legacy: `Uses 3DES and SHA-1, which older Windows and macOS versions need. Prefer the standard PKCS#12 when you can.`), `Save…` (rfd save dialog with `{slug}{extension}`, then `export_to`). `export_to` runs `Workspace::export` (on a `Job` for password formats), writes with `write_file_atomic(path, bytes, format.is_private())` and, for private formats on Unix, then sets the file to 0600 even when it replaced an existing file. Toast `Exported {name} to {file}.` or `Couldn't export {name}: {error}.`
- **Delete…** modal: title `Delete {name}?`, body for keys `The key file {file} will be deleted. This can't be undone, and anything signed with this key can no longer be renewed or re-signed here.`, for other items `The file {file} will be deleted. This can't be undone.`, buttons `Delete` (crimson) and `Cancel` (Esc). Nothing is deleted before `Delete`.

- [ ] **Step 1: Write failing tests** (`app/tests/ws_app.rs`; update `sidebar_has_certificates_and_validate` in `pki.rs` to assert `Keys` and `Templates` now exist):
  - `sidebar_lists_workspace_screens`: the nine labels exist; clicking `Keys`, `Requests`, `CRLs`, `Templates` sets the matching `Screen`.
  - `no_workspace_shows_choice`: Keys screen → `No workspace open`, `New workspace…`, `Open workspace…` exist.
  - `create_workspace_makes_folders`: `create_at(app, tmp/"ws")` → the five folders and `workspace.json` exist; `settings.workspaces.recent[0]` and `last` are that path; `status_text` ends with `ws · 0 keys · 0 certificates · 0 requests · 0 CRLs`; `create_at` on a folder holding a file toasts the "isn't empty" text.
  - `key_notice_shows_once`: with a workspace, Keys screen shows the notice; click `Got it`; a new harness on the same config dir shows no notice.
  - `rescan_on_focus_picks_up_new_files`: copy `root.pem` into `certs/` outside; push `egui::Event::WindowFocused(false)` then `WindowFocused(true)` (or set the viewport focus in `RawInput`), run → status text has `1 certificate`.
  - `import_pfx_asks_for_password`: `transfer::import_path(app, m3/int.p12)` → the password modal (`Password for int.p12`); `submit_password(app, "nope")` → the wrong-password line; `submit_password(app, "rusty-test")` → toast `Imported 3 items from int.p12.`, workspace has 1 key and 2 certificates.
  - `delete_needs_confirmation`: a generated key; `confirm_delete` → the modal text exists and the file still exists; click `Cancel` → file exists; again and click `Delete` → file gone, key gone.
  - `key_export_is_owner_only_even_over_existing_file` (Unix): create `out.pem` with mode 0644, `export_to(app, key, ExportFormat::KeyPem, None, out.pem)` → `Ok`, mode 0600, contents parse to the same SPKI.
  - `palette_lists_workspace_commands`: `filter("new key")` finds `New key`; `enabled(app, "new-key")` is false without a workspace and true with one.
  - `last_workspace_is_remembered`: after `open_at`, `Settings::load(config_dir).workspaces.last == Some(dir)`.
- [ ] **Step 2: Confirm they fail.** Run: `cargo test -p rusty-asn1 --test ws_app`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run and regenerate snapshots.** `cargo test -p rusty-asn1`: M1/M2 snapshots fail only because the sidebar changed. `UPDATE_SNAPSHOTS=1 cargo test -p rusty-asn1`, open each changed PNG and confirm only the sidebar changed (switcher + four items). Then the full suite, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): workspaces: switcher, sidebar screens, import, export and delete`

---

### Task 11: Keys screen

**Depends on:** Task 10.

**Files:**
- Modify: `app/src/workspace/keys_view.rs`
- Create: `app/tests/ws_keys.rs`

**Interfaces:**
- Consumes: `WsState`, `Workspace::{keys, used_by, display_name, comment, created, add_key, unlock, set_name, set_comment}`, `PrivateKey::generate`, `KeyAlgorithm::CHOICES`, `spawn`/`Job`, `transfer::{import_dialog, open_export, confirm_delete}`, `key_notice`, `colon_hex`.
- Produces: `#[derive(Default)] pub struct KeysState { pub filter: String, pub selected: Option<ItemId>, pub new_key: Option<NewKeyForm>, pub generating: Option<Job<Result<PrivateKey, KeyError>>> }`, `pub struct NewKeyForm { pub name: String, pub algorithm: KeyAlgorithm }`, `pub fn open_new_key(app: &mut RustyApp)`, `pub fn generate(app: &mut RustyApp)` (starts the job), `pub fn rows(ws: &Workspace, filter: &str) -> Vec<ItemId>` (sorted by name, case-insensitive; the filter matches name, type and comment).

**Layout** (mockup 24):
- **Header:** title `Keys`, subtitle `{n} in {workspace}`; buttons `Import` (`import` icon) and primary `New key` (`generate-key` icon, rust fill).
- The one-time notice, then the filter field (`filter` icon, hint `Filter keys`).
- **Table** (`egui_extras::TableBuilder`, 30 pt rows): `Name` (entity `key-private`), `Type` (`RSA`, `EC`, `Ed25519`, `DSA`, …), `Size` (`4096`, `P-384`, `–` for Ed25519) in JetBrains Mono, `Used by` (`2 certificates`, `1 certificate, 1 request`, `1 certificate, 1 CRL`; a verify-only key shows a `verify only` pill; a locked key shows a `locked` pill with the `lock` icon; nothing → `–`), `Created` (`%Y-%m-%d`, from metadata, else the file's modification date).
- **Detail** (right pane): entity icon 48 pt, name (editable on double-click; Enter saves via `set_name`), subtitle `{describe()} private key`; card with `File` (relative path, mono), `Permissions` (`0600`, mono; `–` on Windows; crimson when group/other can read), `Format` (`{KeyFormat::label()} PEM` or `DER`), `SHA-256` (SPKI fingerprint, colon hex, truncated with `…`, copy button `Copy SHA-256`), `Comment` (single-line editor saved on focus loss via `set_comment`); `Used by` list of cards (entity icon for each certificate's role, `csr`, `crl`; clicking one switches to that screen with it selected); buttons `Export…`, `Export public key` (opens the export panel preset to Public key (PEM)), `Unlock…` for locked keys (password modal → `unlock`, session only, toast `Unlocked {name} for this session.`), `Delete key…` (crimson outline).
- **New key panel** (right side panel 380 pt, replaces the detail while open): title `New key`, `Name` (required, hint `api.example.com`), `Type` combo with the eight `KeyAlgorithm::label()` choices, help line for RSA 4096: `RSA 4096 can take several seconds to generate.`, buttons `Cancel` and primary `Generate`. While the job runs: a spinner and `Generating…`, Generate disabled. Done → `add_key(name, key, app.now())`, select it, close the panel, toast `Generated {name}.`; an error → crimson line under the button.
- **Empty list:** title `No keys yet`, body `Generate a key, or import one from a PEM, DER or PKCS#12 file.`, buttons `New key` and `Import…`.

- [ ] **Step 1: Write failing tests** (`app/tests/ws_keys.rs`, `common::with_workspace`):
  - `generate_key_from_panel`: click `New key`, type `api` into Name, choose `EC P-256`, click `Generate`, run → toast `Generated api.`, a row `api` with `EC` and `P-256`, `keys/api.pem` exists with mode 0600 (Unix), the detail shows `Permissions` `0600` and `Format` `PKCS#8 PEM`.
  - `name_is_required`: Generate with an empty name → `Enter a name.` and no file written.
  - `used_by_counts`: `add_key` + issue a self-signed cert with it (pki-core API) → the row's `Used by` reads `1 certificate`; the detail lists the certificate's name.
  - `verify_only_and_locked_pills`: copy `m3/dsa2048.key` and `m3/p256-enc-aes256.key` into `keys/`, rescan → pills `verify only` and `locked`; `Unlock…` with `rusty-test` → the `locked` pill is gone and the file bytes are unchanged.
  - `filter_keys`: keys `api` and `mail` → filter `mai` leaves `mail` only.
  - Snapshot `keys_screen` (light, 1280×800, three keys, one selected); compare with mockup 24.
- [ ] **Step 2: Confirm they fail.** Then **Step 3: Implement.** **Step 4:** run `cargo test -p rusty-asn1 --test ws_keys`, the full suite, clippy, fmt; view `keys_screen.png` against mockup 24. Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): Keys screen with generation, details and the one-time notice`

---

### Task 12: New certificate and New request panel

**Depends on:** Task 10.

**Files:**
- Modify: `app/src/workspace/new_item.rs`, `app/src/workspace/forms.rs`
- Create: `app/tests/ws_new.rs`

**Interfaces:**
- Consumes: `pki_core::spec::{Draft, Template, builtin_templates, apply_subject, apply_extensions, apply_all, SubjectRow, SUBJECT_ATTRIBUTES, SubjectInput, rows_from_name, ExtensionSpec, BasicConstraintsSpec, KeyUsageBit, PolicySpec, ValiditySpec, ValidityUnit}`, `Workspace::{issue, create_request, signing_cas, keys, requests, templates, add_key}`, `IssueInput`, `IssueSubjectKey`, `RequestInput`, `create::parse_serial`, `validate_view::parse_at`, `PrivateKey::{generate, hashes, default_hash}`, `spawn`/`Job`.
- Produces:
  - `forms.rs` (shared with Task 14's template editor):
    ```rust
    pub fn subject_rows(ui: &mut egui::Ui, rows: &mut Vec<SubjectRow>) -> bool;           // changed
    pub fn extensions_editor(ui: &mut egui::Ui, spec: &mut ExtensionSpec, text: &mut ExtText) -> bool;
    pub fn validity_editor(ui: &mut egui::Ui, v: &mut ValiditySpec, start_text: Option<&mut String>) -> bool;
    #[derive(Default, Clone)] pub struct ExtText { pub san: String, pub other_eku: String, pub crldp: String, pub ocsp: String, pub ca_issuers: String, pub policies: String, pub permitted: String, pub excluded: String }
    impl ExtText { pub fn from_spec(spec: &ExtensionSpec) -> ExtText; pub fn apply_to(&self, spec: &mut ExtensionSpec); }   // one entry per line; policies "OID [CPS URI]"
    ```
  - `new_item.rs`:
    ```rust
    pub enum NewItemMode { Certificate, Request }
    pub struct NewItemState {
        pub mode: NewItemMode, pub step: u8 /* 0 Subject, 1 Extensions, 2 Sign */,
        pub template: Option<String> /* template name; built-ins by name */, pub from_csr: Option<ItemId>, pub use_request_extensions: bool,
        pub key: Option<ItemId>, pub draft: Draft, pub ext_text: ExtText, pub subject_der: Option<Vec<u8>>,
        pub start_text: String, pub signer: Option<ItemId>, pub hash: Option<SigHash>, pub serial_text: String, pub name: String,
        pub error: Option<String>, pub generating: Option<Job<Result<PrivateKey, KeyError>>>,
    }
    pub fn open(app: &mut RustyApp, mode: NewItemMode);
    pub fn open_from_request(app: &mut RustyApp, csr: ItemId);
    pub fn apply_template(app: &mut RustyApp, how: ApplyHow /* Subject, Extensions, All */);
    pub fn next(app: &mut RustyApp); pub fn back(app: &mut RustyApp);
    pub fn create(app: &mut RustyApp) -> Option<ItemId>;   // builds IssueInput / RequestInput and calls the workspace
    pub fn show(ctx: &egui::Context, app: &mut RustyApp);   // the right side panel, on Certificates and Requests
    ```

**Behaviour** (mockup 25; right side panel 440 pt over the screen; title `New certificate` or `New request`, close button; steps `1 Subject — 2 Extensions — 3 Sign` with the current step in a rust circle; request mode's step 3 is `Create`):
- **Step 1 Subject:** `Template` combo (built-ins first, then user templates; default `TLS server` for certificates, none for requests), `Apply all` button and a `…` menu with `Apply subject` and `Apply extensions`; `Start from` radios `Certificate request` / `Scratch` (certificate mode only; Certificate request shows a combo of the workspace's requests; choosing one sets `subject_der` to its subject, shows the subject rows read-only via `rows_from_name` with an `Edit subject` button that switches to editable rows, or shows the DN text with `This subject can't be edited as fields; it is kept exactly as requested.` when `rows_from_name` is `None`, and adds a checkbox `Use the extensions in the request` (default on)); `Key` combo (workspace keys with `Ready` state, labelled `{name} ({describe})`; hidden when starting from a request) plus `Generate…` (a popup with the key type combo; generates on a job, names the key after the CN or `key`, selects it); `Subject` rows (attribute combo from `SUBJECT_ATTRIBUTES` showing the short name, value field, `—` remove button; `+ Add attribute`); `Validity` (amount, unit combo `days`/`months`/`years`, `from` field defaulting to `app.now()` as `YYYY-MM-DD`, parsed with `parse_at`), checkboxes `Start and end at midnight UTC` and `No well-defined expiry`; `Signed by` combo (`Self-signed` + `signing_cas()` names) and a hash combo from the signing key's `hashes()` (disabled showing `—` for Ed25519). Request mode hides Start from, Validity and Signed by.
- **Step 2 Extensions:** `forms::extensions_editor`: Basic constraints radios `Not included` / `Not a CA` / `CA` with `Path length` (empty = no limit) and `Critical`; Key usage checkboxes (nine, labels from M2's KU labels) + `Critical`; Extended key usage checkboxes `TLS server (serverAuth)`, `TLS client (clientAuth)`, `Code signing`, `Email protection`, `Time stamping`, `OCSP signing` + `Other OIDs` (one per line) + `Critical`; `Subject alternative names` (multi-line, hint `DNS:www.example.com` / `IP:192.0.2.1` / `email:…` / `URI:…`; `DNS:copycn` explained under it as `DNS:copycn copies the common name.`); `Subject key identifier` and `Authority key identifier` checkboxes; `CRL distribution points`, `OCSP responders`, `CA issuers` (URIs, one per line); `Certificate policies` (`OID [CPS URI]` per line); `Name constraints`: `Permitted` and `Excluded` (one per line, hint `DNS:example.com`, `IP:10.0.0.0/8`) + `Critical`.
- **Step 3 Sign / Create:** `Name` (default: the CN, else `certificate`/`request`), `Serial` (certificate mode; empty = `Random`, else hex), and a read-only summary: subject (as the DN text), issuer (`Self-signed` or the CA), validity (`2026-06-01 00:00:00 UTC – 2027-05-31 23:59:59 UTC`), key, hash, the number of extensions. Primary button `Create certificate` / `Create request`.
- **Buttons:** `Cancel`, `Back`, primary `Next: extensions` / `Next: sign` (`Next: create` in request mode).
- **Errors:** any `SpecError`, `CreateError` or `WorkspaceError` text shows in crimson above the buttons of the current step, and `next` from step 1 already validates the subject and validity (`encode_subject`, `range`) and stays on the step when they fail. Nothing is written until Create succeeds.
- **Done:** panel closes, the new item is selected on its screen (`CertListState.selected` = its fingerprint, or `RequestsState.selected`), toast `Created {name}.`.
- The `Template` combo applies nothing by itself: only `Apply all`/`Apply subject`/`Apply extensions` change the form (XCA behaviour), and each shows the toast `Applied {what} from {template}.` (`all`, `the subject`, `the extensions`).

- [ ] **Step 1: Write failing tests** (`app/tests/ws_new.rs`, with a workspace; clicks through the panel; a P-256 key `root` added with the pki-core API):
  - `new_self_signed_ca_from_template`: open `New certificate`, choose template `CA`, click `Apply all`, choose key `root`, type CN `Test Root`, keep `Self-signed`, click `Next: extensions`, `Next: sign`, `Create certificate` → toast `Created Test Root.`; the workspace has one certificate with role Root, basic constraints CA (via `Certificate::basic_constraints`), key usage labels `["Certificate signing", "CRL signing"]` critical, `verify_self_signature() == Valid`, `is_trusted`.
  - `ca_signed_tls_server_with_copycn`: from that CA, generate key `api` (pki-core API), template `TLS server` → `Apply all`, CN `api.example.test`, `Signed by` `Test Root`, create → the certificate's SAN is `[Dns("api.example.test")]`, and `pki_core::validate::validate` with anchors = the root, purpose TLS server, hostname `api.example.test`, time `app.now()` gives `Verdict::Valid`.
  - `from_request_uses_request_subject_and_key`: import `req.csr`; open via `open_from_request`; signed by Test Root; create → subject DER equals the CSR's, SPKI equals the CSR's, SAN contains `req.example.test`.
  - `tampered_request_is_refused`: import a copy of `req.csr` with its last byte XOR 1; Create → `This request's signature doesn't verify, so it can't be signed.` shown, no certificate added.
  - `invalid_input_explained`: C `USA` then `Next: extensions` → `Subject: A country (C) is two letters, such as US.` shown, step stays 0; a SAN line `DNX:a` then Create → the "isn't a name" text, nothing written.
  - `apply_subject_only`: user template with subject `O=Acme` saved via `save_template`; `Apply subject` → rows contain `O`/`Acme`, extensions unchanged.
  - `new_request_mode_creates_csr`: `New request`, key `root`, CN `req2.example.test`, SAN `DNS:req2.example.test`, `Next: extensions`, `Next: create`, `Create request` → the workspace has the CSR, it verifies, its requested extensions contain the SAN.
  - Snapshot `new_certificate_subject` (light, step 1 with template TLS server, key selected, rows CN/O/C); compare with mockup 25.
- [ ] **Step 2: Confirm they fail.** Then **Step 3: Implement.** **Step 4:** run `cargo test -p rusty-asn1 --test ws_new`, the full suite, clippy, fmt; view the snapshot against mockup 25. Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): New certificate and New request panel with templates`

---

### Task 13: Certificates screen: workspace certificates and actions

**Depends on:** Task 12.

**Files:**
- Modify: `app/src/pki/cert_list.rs`, `app/src/pki/mod.rs` (`handle_action` for workspace items), `app/src/pki/detail.rs` (workspace header extras), `app/src/pki/validate_view.rs` (only where it reads `ListedCert.tab_uid`)
- Create: `app/tests/ws_certs.rs`

**Interfaces:**
- Consumes: `WsState`, `Workspace::{certs, display_name, is_trusted, set_trusted, revocation, revoke, unrevoke, renew, issuer_of, abs_path}`, `transfer::{open_export, confirm_delete}`, `new_item::open`, `detail::show_item`, `open_in_workbench`, `forms::validity_editor`.
- Produces:
  - `pub enum CertOrigin { Tab { uid: u64, name: String, item: usize, offset: usize }, Workspace { id: ItemId } }`; `ListedCert { cert, fingerprint, origin: CertOrigin }` (replaces `tab_uid`/`tab_name`/`item`/`offset`; callers updated).
  - `collect(app)` lists workspace certificates first (workspace order), then open-document certificates not already listed (deduplicated by fingerprint). The cached list's key includes `ws.open.generation` (and the workspace path).
  - `pub fn open_in_workbench_ws(app: &mut RustyApp, id: ItemId)`: opens the file with `app.open_path(abs_path)` (or activates its tab) and selects the item whose fingerprint matches, via M2's `open_in_workbench`.
  - `pub struct RenewForm { pub cert: ItemId, pub validity: ValiditySpec, pub start_text: String, pub error: Option<String> }`, `pub struct RevokeForm { pub cert: ItemId, pub reason: RevocationReason, pub date_text: String, pub error: Option<String> }` in `CertListState`; `pub fn renew_confirmed(app)`, `pub fn revoke_confirmed(app)`.

**Behaviour:**
- **Header:** with a workspace, subtitle `{n} in {workspace}` and, when open documents add certificates, `{n} in {workspace}, {m} from open files`; without one, the M2 subtitle. A primary `New certificate` button (`new_item::open(app, Certificate)`) and `Import` when a workspace is open.
- **Rows** gain a `Revoked` pill (crimson) for workspace certificates with a revocation record, and the `key-private` mini icon when the workspace holds their key.
- **Detail** for a workspace certificate adds, under M2's header: the editable name and comment, `Key: {key name}` or `Key: not in this workspace`, `Issued by` the workspace CA's name when `issuer_of` finds it, a checkbox `Trust this CA for validation` (CA certificates only; `set_trusted`), and `Revoked on {date} ({reason})` when revoked. Buttons after M2's `Validate` and `Open in ASN.1 workbench`: `Export…`, `Renew…` (enabled when it can be renewed), `Revoke…`/`Unrevoke` (enabled when its issuer is in the workspace), `Delete…`.
- **Renew…** popup: validity editor defaulting to the old certificate's duration in days, `from` now; `Renew` → toast `Renewed {name}. The new certificate is {new name}.` and the new one is selected; errors in crimson.
- **Revoke…** popup: reason combo (every `RevocationReason` but `RemoveFromCrl`, default `Unspecified`, labels from M2), date (default now, `parse_at`), the note `The revocation takes effect for others when you generate a new CRL for {CA name}.`, `Revoke` (crimson) → toast `Revoked {name}.`. `Unrevoke` asks `Remove the revocation of {name}?` with `Remove` / `Cancel`.
- **Selection (folds M2 N5):** `selected` stays a fingerprint; after every list rebuild it is re-resolved, and when the fingerprint is gone the detail shows nothing instead of whatever now sits at the old index. No row index is kept across rebuilds.
- `DetailAction::OpenInWorkbench` for a workspace origin → `open_in_workbench_ws`; `DetailAction::Validate` → the Validate target is set from the certificate's bytes (`set_target_from_bytes(app, name, der)`).

- [ ] **Step 1: Write failing tests** (`app/tests/ws_certs.rs`; workspace built with the pki-core API: CA `Test Root` and leaf `api.example.test`):
  - `workspace_certs_listed_with_open_files`: Certificates screen shows `2 in ws`; opening the tab `X509.cer` (sample) → `2 in ws, 1 from open files`; both workspace certs and `100` are listed, the leaf nested under the root.
  - `revoke_then_crl_marks_leaf_revoked`: select the leaf, `Revoke…`, reason `Key compromise`, click `Revoke` → toast `Revoked api.example.test.`, the `Revoked` pill exists; `generate_crl` (pki-core) then validating the leaf with `RevocationMode::Require` and the workspace CRL gives `CertBadge::Revoked`.
  - `renew_keeps_key_and_subject`: `Renew…` → `Renew` → a certificate named `api.example.test (renewed)` with the old SPKI and subject DER, selected.
  - `trust_toggle_saved`: uncheck `Trust this CA for validation` on the root → `workspace.json`'s `trusted` no longer has it; check it again → it does.
  - `selection_survives_list_change` (N5): select the leaf, delete the root's file outside and rescan → the detail still shows `api.example.test`; delete the leaf's file and rescan → no detail, no other certificate shown in its place.
  - `open_workspace_cert_in_workbench`: `Open in ASN.1 workbench` on the leaf → a tab with its file is active in `TabView::Tree` and the selected node starts at offset 0.
- [ ] **Step 2: Confirm they fail.** Then **Step 3: Implement** (update M2 tests in `pki.rs` that construct or read `ListedCert` fields). **Step 4:** `cargo test -p rusty-asn1`, clippy, fmt; the M2 `certificates_screen` snapshot must be unchanged (no workspace in that test). Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): workspace certificates on the Certificates screen: renew, revoke, trust, export`

---

### Task 14: Requests, CRLs and Templates screens

**Depends on:** Task 12.

**Files:**
- Modify: `app/src/workspace/requests_view.rs`, `app/src/workspace/crls_view.rs`, `app/src/workspace/templates_view.rs`
- Create: `app/tests/ws_lists.rs`

**Interfaces:**
- Consumes: `Workspace::{requests, crls, templates, generate_crl, signing_cas, meta.cas, save_template, delete_template, display_name}`, `detail::show_item` (CSR and CRL views from M2, wrapped in a `source::Item { offset: 0, len, in_pkcs7: false }`), `new_item::{open, open_from_request}`, `forms::{subject_rows, extensions_editor, validity_editor, ExtText}`, `transfer::{open_export, confirm_delete}`, `builtin_templates`.
- Produces: `RequestsState { filter, selected: Option<ItemId> }`, `CrlsState { selected: Option<ItemId>, generate: Option<GenerateForm> }` with `pub struct GenerateForm { pub ca: Option<ItemId>, pub days: String /* "30" */, pub hash: Option<SigHash>, pub error: Option<String> }` and `pub fn generate_confirmed(app)`, `TemplatesState { selected: Option<TemplateRef>, editing: Option<(Template, ExtText, Option<PathBuf>)>, error: Option<String> }` with `pub enum TemplateRef { BuiltIn(String), User(PathBuf) }`, `pub fn duplicate(app, from: TemplateRef)`, `pub fn save_editing(app)`.

**Behaviour:**
- **Requests:** title `Requests`, subtitle `{n} in {workspace}`, buttons `Import` and primary `New request`; table `Name`, `Subject` (DN), `Key` (`yes` when the workspace holds the key, else `–`), `Signed` (`yes` when a workspace certificate has the CSR's SPKI and subject); detail = M2's CSR view plus `Sign…` (opens `open_from_request`), `Export…`, `Delete…`. Empty: `No requests yet` / `Create a request from a key, or import one.`.
- **CRLs:** title `CRLs`, subtitle, buttons `Import` and primary `Generate CRL…`; table `Name`, `CRL number`, `This update`, `Next update`, `Entries`; detail = M2's CRL view plus `Export…`, `Delete…`. **Generate CRL panel** (right side panel): `CA` combo (`signing_cas()` whose key usage allows CRL signing), `Next update in` days field (default `30`), hash combo, and the CA's revocation records as a table (`Serial`, `Certificate` name when known, `Revoked on`, `Reason`); `Generate` → `generate_crl`, toast `Generated CRL {number} for {CA name}.`, the new CRL selected; invalid days → `Choose a next update between 1 and 3650 days.`. Empty: `No CRLs yet` / `Revoke certificates on the Certificates screen, then generate a CRL here.`.
- **Templates:** title `Templates`, subtitle `{n} in {workspace}` (user templates), primary `New template`; list with a `Built-in` section (CA, TLS server, TLS client; `template` icon, a `built-in` pill) then the user's; detail = read-only summary for built-ins with `Duplicate` (copy named `{name} copy`, opened in the editor), and for user templates the editor: `Name`, `Comment`, `forms::subject_rows`, `forms::validity_editor` (no start field), `forms::extensions_editor`, buttons `Save` (validates `ExtText::apply_to` entries with `parse_general_name`/`parse_subtree`; errors in crimson; `save_template`, toast `Saved template {name}.`), `Delete…` (confirmation modal, `delete_template`).

- [ ] **Step 1: Write failing tests** (`app/tests/ws_lists.rs`):
  - `requests_list_and_sign`: import `req.csr` → Requests lists `req.example.test` with `Key` `–`; click `Sign…` → the New certificate panel opens with `Start from` `Certificate request` selected and the request chosen.
  - `generate_crl_from_panel`: workspace with CA and a revoked leaf (pki-core API) → CRLs `Generate CRL…`, CA preselected, the records table shows the leaf's serial, `Generate` → toast `Generated CRL 1 for Test Root.`, the list row shows `1` entry, and the detail (M2 view) shows `1 revoked certificate`; days `0` → the days error, nothing written.
  - `duplicate_builtin_and_edit`: Templates → select `TLS server` → `Duplicate` → editor named `TLS server copy`; uncheck `Non-repudiation`, add the EKU `Other OIDs` line `1.3.6.1.5.5.7.3.17`, `Save` → `templates/tls-server-copy.json` exists and parses with `Template::from_json`; the key usage no longer has nonRepudiation; it appears in the New certificate template combo.
  - `template_errors_explained`: a SAN line `DNX:a` → `Save` shows the "isn't a name" text, no file written.
- [ ] **Step 2: Confirm they fail.** Then **Step 3: Implement.** **Step 4:** `cargo test -p rusty-asn1 --test ws_lists`, full suite, clippy, fmt. Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): Requests, CRLs and Templates screens`

---

### Task 15: Validate with the workspace, and Re-sign with workspace key

**Depends on:** Task 10.

**Files:**
- Modify: `app/src/pki/validate_view.rs`, `app/src/state/settings.rs` (`TrustPref::Workspace`), `app/src/pki/detail.rs` (`DetailAction::Resign`), `app/src/pki/mod.rs`, `app/src/commands.rs` (`resign` run/enabled)
- Create: `app/tests/ws_validate.rs`

**Interfaces:**
- Consumes: `Workspace::{cert_pool, crl_list, trusted_cas, keys, generation, name}`, `create::resign`, `Document::replace_element`, `DocTab::doc_changed`, M2's `build_anchors`/`prepare`/`inputs_key`.
- Produces:
  - `TrustPref::Workspace`, labelled `Workspace CAs`, after the three M2 choices; serialised as `"Workspace"` (old settings files load unchanged).
  - `prepare` puts `ws.cert_pool()` **first** among the pools (spec C order: workspace, then the file, then open documents, then fetched) and adds `ws.crl_list()` to the CRLs; `build_anchors` with `Workspace` uses `TrustAnchors::new("workspace CAs", ws.trusted_cas())` (all purposes), and without a workspace returns `Missing::Message("Open a workspace, or choose other trust anchors.")`; with no trusted CA: `Missing::Message("No workspace CA is trusted yet. Tick \"Trust this CA for validation\" on a CA certificate.")`.
  - `inputs_key` includes the workspace path and `generation`, so any workspace change clears the verdict (M2's stale-verdict rule).
  - `DetailAction::Resign` and `pub fn resign_with(app: &mut RustyApp, tab_uid: u64, key: ItemId) -> Result<(), String>`: the tab's single Certificate/CRL/CSR root element is replaced by `create::resign(doc bytes of that element, key)` through `doc.replace_element` (undoable), `doc_changed()`, toast `Re-signed with {key name}.`; errors as toasts.
- **Behaviour:** In a workbench tab's Certificate view whose document holds exactly one certificate, CRL or CSR, the header gets `Re-sign with workspace key…` (`sign` icon) when a workspace with at least one `Ready` signing key is open: a popup lists those keys (`{name} ({describe})`), keys whose public key equals the object's (or its issuer's, when the issuer is a workspace certificate) listed first; choosing one calls `resign_with`. The `resign` command opens the same popup for the active tab and is enabled only then. Never automatic (spec "Re-signing").

- [ ] **Step 1: Write failing tests** (`app/tests/ws_validate.rs`; workspace with trusted CA `Test Root` and leaf `api.example.test`, all made with the pki-core API, `clock = 2026-06-01`):
  - `validate_with_workspace_cas`: set the leaf as target (`set_target_from_bytes`), trust `Workspace CAs`, purpose TLS server, host `api.example.test`, `run` → `Valid`; untrust the root (`set_trusted(false)`) and run → not Valid with the "No workspace CA is trusted yet" toast.
  - `workspace_supplies_intermediates_and_crls`: a sub-CA issued by the root and a leaf under the sub-CA in the workspace; target = only the leaf's bytes; trust the root as an anchor file → the chain has 3 certificates and the sub-CA card's source reads `workspace ws`; revoke the leaf, generate a CRL, run again → the leaf's badge is `Revoked`.
  - `workspace_change_clears_verdict`: after a Valid run, `generate_crl` (or any `set_comment`) and a frame → the result is gone and `export-report` is disabled (M2 rule).
  - `old_settings_load`: a `settings.json` written by M2 (`"trust":"Both"`) loads with `TrustPref::Both`; `TrustPref::Workspace` round-trips.
  - `resign_edited_certificate`: open the workspace root's PEM as a tab, change one byte of its CN with `doc.set_content` so `verify_self_signature()` is `Invalid`, click `Re-sign with workspace key…` and the root key → the tab's certificate verifies `Valid`, the tab is dirty, `Undo` restores the edited bytes; with no workspace open the button doesn't exist.
- [ ] **Step 2: Confirm they fail.** Then **Step 3: Implement.** **Step 4:** `cargo test -p rusty-asn1`, `cargo test -p pki-core --test pkits` (unchanged validator), clippy, fmt. Expected: PASS, PKITS 0 mismatches.
- [ ] **Step 5: Commit** `feat(app): workspace CAs, certificates and CRLs in validation; re-sign with a workspace key`

---

### Task 16: README, NOTICE, milestone smoke test and release check

**Depends on:** Tasks 1–15.

**Files:**
- Modify: `README.md`, `NOTICE.md`, `app/tests/smoke.rs`

**Behaviour:**
- **README:** a "Milestone 3: workspace management" section in the same style as M1/M2: workspaces (folder layout, `workspace.json`, rescans, unencrypted keys at 0600 with the notice), keys (types, verify-only types, import formats incl. encrypted PKCS#8, traditional encrypted PEM and PKCS#12, export formats), requests, certificates (self-signed, CA-signed, from a request, templates and Apply subject/extensions/all, renew, revoke, trust), CRLs, PKCS#7/PKCS#12 import and export, "Workspace CAs" and the workspace in chain building, Re-sign with workspace key. Update "Certificate view" (PKCS#12 can be imported into a workspace), the shortcut/command list if it names commands, the project layout (`pki-core` now creates and stores), and the roadmap (Milestone 3: done). **Known limitations** additions: private keys are unencrypted at rest by design, and on Windows the 0600 mode doesn't apply (files get the folder's permissions); RC4-encrypted and PBMAC1-protected PKCS#12 files can't be read; the compatible PKCS#12 export uses 3DES and SHA-1; DSA, brainpool, Ed448 and X25519/X448 keys are verify-only; name constraints can't be edited for directory names; changes made outside the app are picked up when the window regains focus, not while it has focus; two copies of the app on one workspace can overwrite each other's `workspace.json` changes; deleting is permanent.
- **NOTICE:** the new crates with licences from `cargo metadata` (aes, cbc, des, rc2, hmac, pkcs5, pkcs8, pbkdf2, scrypt, salsa20, getrandom, zeroize, aes-gcm, ghash, polyval, universal-hash, aead, cipher, inout, block-padding, ctr: MIT OR Apache-2.0 / Apache-2.0 OR MIT as each states), and the XCA attribution for the built-in templates ("adapted from XCA's `misc/CA.xca`, `TLS_server.xca`, `TLS_client.xca`", BSD licence, values only).
- **`milestone3_smoke`** (end to end in one harness, `clock = 2026-06-01`): create a workspace; dismiss the key notice; New key `root` (EC P-384); New certificate from `CA` (Apply all, self-signed, CN `Smoke Root`); New key `web` (EC P-256); New certificate from `TLS server` signed by `Smoke Root`, CN `web.example.test`; New request from `web`; import `m3/int.p12` with `rusty-test`; revoke `web.example.test`; generate a CRL; export the leaf as PKCS#12 (`export_to` into the temp dir) and import that file into a second workspace; Validate the leaf with `Workspace CAs` → not Valid with the Revoked badge; unrevoke, generate CRL 2, validate → `Valid`; quit (no prompt) and confirm `session.json` and `settings.json` contain no `PRIVATE KEY` text and no password.
- **Release check:** `cargo run --release -p rusty-asn1`, open a workspace, generate an RSA 4096 key (UI stays responsive, spinner shown), take a screenshot of the Keys screen and compare with mockup 24; kill only the PID you started. Run `cargo test -p pki-core --release -- --ignored generate_rsa_4096_signs`.

- [ ] **Step 1: Write the smoke test**, run it: `cargo test -p rusty-asn1 --test smoke milestone3_smoke`. Expected: PASS.
- [ ] **Step 2: Update README and NOTICE** (licence strings checked against `cargo metadata --format-version 1`).
- [ ] **Step 3: Full verification:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo test -p pki-core --test pkits`, `cargo test -p pki-core --test openssl_crosscheck`, `cargo test -p pki-core --test openssl_m3`, `cargo test -p asn1-core --test no_c_deps`, the release check. Expected: all PASS.
- [ ] **Step 4: Commit** `docs: milestone 3 README, notices and end-to-end smoke test`

---

## Spec coverage (self-review)

| Spec B item | Task |
|---|---|
| Workspace folder, five subfolders, `workspace.json` (names, comments, links recomputed, CA counters, revocations, trust flags) | 7, 8, 10 |
| Readable by OpenSSL, works with git (plain PEM, stable JSON with sorted maps) | 7, 9 |
| Unencrypted keys 0600, one-time notice | 7, 10, 11 |
| Several workspaces, one at a time, recent list | 10 |
| Keys: generate RSA 2048/3072/4096, EC P-256/384/521/secp256k1, Ed25519; DSA/brainpool/Ed448 verify-only | 2, 11 |
| Keys: import PEM/DER/PKCS#8 (encrypted → password), export PEM/DER/PKCS#8, encrypted PKCS#8, public key | 2, 3, 8, 10 |
| Key details: type, size/curve, fingerprint, used by | 7, 11 |
| CSR: create from key + subject + extensions + template, import/export, view, sign | 5, 8, 12, 14 |
| Certificates: self-signed or CA-signed, from CSR or scratch; subject DN, validity (days/months/years, midnight, no expiry), serial, hash; all listed extensions | 4, 5, 8, 12 |
| Templates: built-in CA / TLS server / TLS client from XCA, user templates, Apply subject / extensions / all | 4, 12, 14 |
| Import PEM/DER/PKCS#7/PKCS#12 (all items, key matched to cert); export PEM/DER/PEM chain/PKCS#7/PKCS#12 with password | 6, 8, 10 |
| Detail view, Open in ASN.1 workbench (M2 reused for workspace items) | 13, 14 |
| Renew (same key, new validity), revoke (reason + date into the CA's list) | 5, 8, 13 |
| CRLs: generate (next update, CRL number, hash), import/export, view | 5, 8, 14 |
| Settled: rescan on open and focus, new files picked up, missing metadata dropped with a notice, links by public key | 7, 10 |
| Settled: Re-sign with workspace key… (explicit, app layer calls pki-core) | 5, 15 |
| Spec C: workspace in chain building, "workspace CAs marked trusted" as anchors | 15 |
