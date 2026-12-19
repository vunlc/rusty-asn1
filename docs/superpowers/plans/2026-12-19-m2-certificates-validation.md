# Milestone 2: Certificate Viewing, Chain View and Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** View certificates, CSRs, CRLs and bundles from any open document, see the certificates of all open documents as a CA → intermediate → leaf tree, and validate a certificate chain with a hand-written, fail-closed RFC 5280 path validator that explains every check in plain language. It covers spec sections B (viewing only), C and the Validate screen.

**Architecture:** A new GUI-free crate `crates/pki-core` holds the PKI model and the validator. It parses certificates, CRLs and CSRs with its own small DER reader (exact byte ranges, so signatures are checked over the original bytes and the app can jump to the ASN.1 node). It uses `x509-cert` only to decode extension values, and RustCrypto crates only for signatures. Path building and validation take their certificates from a list of `CertSource`s (the seam for M3's workspace), trust anchors from a `RootsProvider` or a file, and network data from a `Fetcher`. All three are injectable, so tests never touch the network or the OS trust store. The app adds a "Certificate" view to workbench tabs, a Certificates screen and a Validate screen, all reading the open tabs through a per-tab extraction cache.

**Tech Stack:** Rust 2024; existing workspace (eframe/egui 0.38, asn1-core); new: der 0.8.3, spki 0.8.1, const-oid 0.10.3, x509-cert 0.3.2, x509-ocsp 0.3.0-rc.1, rsa 0.10.0, p256/p384/k256 0.14.0, p521 0.14.1, bp256/bp384 0.14.0, ecdsa 0.17.1, ed25519-dalek 3.0.0, dsa 0.7.0, crypto-bigint 0.7.12, signature 3.0.0, rustls-native-certs 0.8.5, ureq 3.6.0 (no TLS). Test-time only: the `openssl` CLI (3.4 or later) and NIST PKITS data.

**Spec:** `docs/superpowers/specs/2026-12-19-rusty-asn1-design.md` (approved). Visual design: `docs/design/ui-ux/mockups/22-m2-certificate-light.png` and `23-m2-validate-light.png`. M1 decisions that shaped the code: `docs/superpowers/plans/2026-12-19-m1-asn1-workbench-rulings.md`.

**Later plans:** Milestone 3 (workspace management) will add key/CSR/certificate generation, CA signing, CRL generation, templates, import/export (including PKCS#12), the workspace folder, the Keys/Requests/CRLs/Templates screens, "workspace CAs" as trust anchors and "Re-sign with workspace key…".

## Scope rulings (made for this plan)

- **Keys/Requests/CRLs/Templates sidebar items are absent in M2.** The approved mockups 22 and 23 show only Workbench, Certificates, Validate, Tools and Settings, and M1 forbids placeholder screens. CSRs and CRLs are viewed through the workbench "Certificate" view.
- **The Certificates screen shows the certificates of every open document** (deduplicated by SHA-256), as an issuer tree, with the detail view beside it (mockup 22). It has no workspace in M2.
- **PKCS#12 is deferred to M3.** The only pure-Rust reader that resolves cleanly is `p12-keystore 0.4.3`. Its version is compatible, but it brings a second ASN.1 stack (x509-parser, asn1-rs, nom: 45 more crates) plus RC2 and 3DES. RustCrypto `pkcs12` is still `0.2.0-rc.0`. Reading one also needs a password prompt and key-bag decryption, which belong with M3's key import/export. In M2 a `.pfx` still opens in the workbench tree, and its Certificate view says it is password-protected.
- **PKCS#7 bundles are read by our own DER walk, not by `cms`.** `cms` is only `0.3.0-rc.2`, and it decodes certificates with `x509-cert`, which can't represent the 1950 dates that PKITS uses.
- **Own structural parser.** `der 0.8.3` only accepts UTCTime years 1970–2049. Measured: `x509-cert` rejects PKITS `Validpre2000UTCnotBeforeDateTest3EE.crt` (notBefore 1950-01-01). So pki-core parses Certificate, TBSCertificate, CertificateList, CertificationRequest, Name and Time itself, and decodes extension *values* with `x509_cert::ext::pkix` types.
- **Test chains are fixtures generated once with the openssl CLI** (`tools/gen_pki_fixtures.sh`) and committed. The openssl cross-check test generates its own chains with openssl at test time. No RustCrypto builders are used in tests: the generator stays independent of the code under test.
- **Trust choices in M2:** "OS roots", "Anchor file" and "OS roots + anchor file". "Workspace CAs" is not shown. A session-only "Trust this root" action on an untrusted root card adds that root as an anchor for the rest of the session (never persisted).
- **OS roots are trust anchors only.** They are not a source of intermediates. Spec C lists "OS trust roots" in the chain-building order. In practice, a root the user did not choose to trust can't complete a path.
- **Revocation in the app is best effort.** CRLs from the target's file, other open documents and online fetches are used. When there is no CRL, the result is "Not checked", which doesn't fail the chain. PKITS and the cross-check run in `Require` mode.
- **Issuing Distribution Point is supported in its common form (controller ruling).** "Partitioned CRL distribution points" is read narrowly. A CRL's IDP `distributionPoint` fullName is matched against the certificate's distribution points (RFC 5280 §6.3.3 (b)(2)), and `onlyContainsUserCerts`/`onlyContainsCACerts` are honoured. A CRL whose scope excludes the certificate simply doesn't cover it. Still reported as unsupported: `onlySomeReasons` (in the IDP) and `reasons` (in a CRLDP), `indirectCRL` and `cRLIssuer`, `onlyContainsAttributeCerts`, `nameRelativeToCRLIssuer` on either side, delta CRLs and `freshestCRL`. Real CA CRLs such as the bundled DigiCert `X509_CRL.crl` (IDP with two fullName URIs) are therefore usable.
- **Signature algorithms:** RSA PKCS#1 v1.5 (SHA-1/224/256/384/512), RSASSA-PSS (MGF1 with the same hash), ECDSA on P-256/P-384/P-521/secp256k1/brainpoolP256r1/brainpoolP384r1, Ed25519 and DSA (verify only, with parameter inheritance). Unsupported, which counts as a failure: Ed448 (only `ed448-goldilocks 0.14.0-pre.15` exists), brainpoolP512r1 (no RustCrypto crate), P-224, explicit curve parameters, and MD2/MD5 (insecure).

## Global Constraints

- Pure Rust only: "No OpenSSL, no C crypto libraries (user decision). All cryptography comes from pure-Rust crates (RustCrypto). No `ring` or `aws-lc-rs` either, because they contain C/assembly." `cargo tree --workspace --target all -e normal,build,dev` must list none of `openssl-sys`, `openssl`, `ring`, `aws-lc-sys`, `aws-lc-rs`, `native-tls`, `rustls`, `rustls-webpki`, `webpki-roots` (Task 1 extends the guard). `openssl-probe` (pure Rust, from rustls-native-certs on Linux) and the macOS `security-framework` bindings are allowed.
- Exact versions, all added to `[workspace.dependencies]` and verified together (one digest/signature generation, `cargo tree -d` adds only `core-foundation 0.9/0.10`, `no_c_deps` passes):
  `der = { version = "=0.8.3", features = ["std", "oid"] }`, `spki = { version = "=0.8.1", features = ["std"] }`, `const-oid = "=0.10.3"`, `x509-cert = { version = "=0.3.2", default-features = false, features = ["std"] }`, `x509-ocsp = { version = "=0.3.0-rc.1", features = ["std"] }`, `rsa = { version = "=0.10.0", default-features = false, features = ["std", "encoding", "pkcs1v15"] }`, `p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa", "std"] }`, `p384` (same, `=0.14.0`), `p521` (same, `=0.14.1`), `k256` (same, `=0.14.0`), `bp256 = { version = "=0.14.0", default-features = false, features = ["ecdsa", "arithmetic", "std"] }`, `bp384` (same, `=0.14.0`), `ecdsa = { version = "=0.17.1", default-features = false, features = ["algorithm", "der", "digest", "std"] }`, `ed25519-dalek = { version = "=3.0.0", default-features = false, features = ["fast", "alloc"] }`, `dsa = { version = "=0.7.0", default-features = false }`, `crypto-bigint = { version = "=0.7.12", features = ["alloc"] }`, `signature = { version = "=3.0.0", features = ["alloc", "digest"] }`, `rustls-native-certs = "=0.8.5"`, `ureq = { version = "=3.6.0", default-features = false }`. Reuse the existing `sha1`/`sha2`/`md-5` 0.11, `chrono`, `thiserror`, `hex`, `serde`.
- **Fail closed** (spec anti-goal): "Reporting a certificate as valid when it is not … any unknown critical extension, unsupported algorithm or parse error is a failure, never a pass." `Unsupported` is never `Valid`.
- Signatures are verified over the **original** bytes (TBS, TBSCertList, CertificationRequestInfo, tbsResponseData), never over re-encoded structures. PKI views never change a document's bytes.
- Files, pasted text, anchor files and every fetched HTTP body are capped at **16 MiB** (`asn1_core::input::MAX_INPUT_BYTES`), with the M1 message `This file is {size:.1} MB. Rusty ASN.1 opens files up to 16 MiB.` for files.
- Network only on an explicit user action ("Fetch online…"), only `http://`, with a 15 s global timeout. `https://` is reported as unsupported before any I/O.
- All times are UTC and displayed as `2026-11-15 23:59:59 UTC` (`%Y-%m-%d %H:%M:%S UTC`); dates alone as `%Y-%m-%d`.
- English only. UI copy is in sentence case, written from the user's perspective, and errors say what happened and what to do. Explanations are full sentences ending with a period.
- Config files go through `state::write_atomic` (dir 0700, files 0600). User-chosen exports go through `workbench::save::write_file_atomic`.
- Patina palette, Inter for UI and JetBrains Mono for serials, fingerprints and hex. Icons follow `assets/README.md`: `ui`/`entity` icons get `currentColor` substitution, and `status` badges are full colour.
- Private keys are never persisted unsaved (M1 ruling L2). M2 adds no key handling. The validation report and settings never contain key material.
- Tests: kittest tests use `RustyApp::new_for_test` (temp config dir, `TextClipboard::Fake`) and never touch the real clipboard or config. They also never use the real network (only `127.0.0.1` listeners started by the test), never read the OS trust store (`FixedRoots`), and always pass an explicit validation time (`app.clock`, `ValidationInput.time`).
- Work on branch `m2-certificates-validation` from `main`. Never commit `ref/`, `target/` or `.DS_Store`.

## Review Focus

1. **Real-world bundles in any order.** Think of a PEM with the root first, unrelated certificates and duplicates, or a P7B whose leaf isn't first. Quick validate must pick the leaf and still build the path. Pinned by `choose_leaf_from_unordered_bundle` (Task 17) and `builds_path_from_shuffled_pool_with_duplicates` (Task 7).
2. **Certificates that strict DER libraries reject, or that are damaged.** Examples: 1950 UTCTime, negative or 21-byte serials, BER lengths, truncated bytes. The parser must accept what is well-formed, return a `ParseError` for the rest, and never panic. Pinned by `cert_parse_never_panics_on_prefix_or_flip` (Task 3) and `pkits_all_files_parse` (Task 11).
3. **Hostile network answers.** These include `https://` URLs, redirects, bodies over 16 MiB, garbage instead of a certificate, and dead hosts. The user should get a logged, explained failure, with no hang beyond the timeout and no crash. Pinned by `http_fetcher_caps_body_at_16_mib`, `https_is_rejected_before_any_io` and `garbage_ca_issuer_is_logged_not_fatal` (Task 12).
4. **Path-building blowup.** Think of many certificates sharing one subject name, or cross-signing loops. Building must terminate quickly with bounded work. Pinned by `builder_terminates_on_name_loops` (Task 7).
5. **A large CRL among the open documents** (the bundled 1 MB `X509_CRL.crl` has 21,849 entries). Lookups must not be linear per certificate per frame. Pinned by `crl_index_lookup_is_fast` (Task 10).
6. **IDP scope matching must fail closed.** A CRL that is wrongly taken to cover a certificate turns into a false "not revoked". So names match exactly (URIs byte for byte), and a certificate that no CRL covers is "Not checked" or, in `Require`, a failure, never a pass. Pinned by `idp_with_other_uri_does_not_cover`, `only_ca_certs_crl_excludes_leaf` (Task 10) and PKITS 4.14.3/4.14.11/4.14.12 (Task 11).

---

## File Structure

```
Cargo.toml                                   + member crates/pki-core, + pinned workspace deps
tools/gen_pki_fixtures.sh                    openssl CLI script that (re)generates the committed fixtures
crates/asn1-core/tests/no_c_deps.rs          + TLS bans, + pki-core/ureq presence assertions
crates/pki-core/
  Cargo.toml
  src/lib.rs                                 module exports, ParseError
  src/der_util.rs                            minimal DER TLV reader with absolute offsets
  src/time.rs                                UTCTime/GeneralizedTime → chrono (1950–9999)
  src/name.rs                                Name/Rdn/Atv, RFC 5280 §7.1 comparison, RFC 4514-style display
  src/oids.rs                                OID constants (algorithms, extensions, EKUs, attributes, policies)
  src/alg.rs                                 AlgorithmId, signature algorithm names
  src/key.rs                                 Spki, KeyKind, Curve, key descriptions, DSA params
  src/cert.rs                                Certificate, Extension, CertRole, fingerprints
  src/crl.rs                                 Crl, CrlEntry, RevocationReason, serial index
  src/csr.rs                                 Csr, Attribute
  src/ext.rs                                 typed extension accessors + ExtDisplay for the UI
  src/source.rs                              extract(): certs/CRLs/CSRs from DER, PEM bundles, PKCS#7; PKCS#12 detection
  src/sig.rs                                 signature verification (RSA, PSS, ECDSA, Ed25519, DSA)
  src/store.rs                               CertSource trait, CertPool, TrustAnchors
  src/trust.rs                               RootsProvider, OsRoots, FixedRoots, anchors_from_bytes
  src/build.rs                               path building
  src/validate/mod.rs                        inputs, results, verdicts, validate()
  src/validate/path.rs                       RFC 5280 §6.1 state machine
  src/validate/names.rs                      name constraints + hostname matching
  src/validate/policy.rs                     certificate policies (no mapping)
  src/validate/revocation.rs                 CRL processing
  src/fetch.rs                               Fetcher, HttpFetcher (ureq, http only), MapFetcher, OfflineFetcher, validate_online
  src/ocsp.rs                                OCSP request/response
  src/report.rs                              plain-text report
  tests/data/fixtures/*                      generated chains, CRLs, CSR, OCSP, per-algorithm certs
  tests/data/pkits/{certs,crls}/*, README.md, cases.tsv
  tests/pkits.rs, tests/openssl_crosscheck.rs
app/src/pki/mod.rs                           PkiState, extraction cache, JobRunner, status text
app/src/pki/detail.rs                        certificate/CSR/CRL detail views (shared)
app/src/pki/cert_list.rs                     Certificates screen
app/src/pki/validate_view.rs                 Validate screen
app/tests/pki.rs                             M2 kittest tests
```

---

### Task 1: pki-core scaffold, pinned dependencies, no-C guard, fixtures

**Files:**
- Modify: `Cargo.toml`, `crates/asn1-core/tests/no_c_deps.rs`
- Create: `crates/pki-core/Cargo.toml`, `crates/pki-core/src/lib.rs` (+ empty module files from the File Structure), `tools/gen_pki_fixtures.sh`, `crates/pki-core/tests/data/fixtures/*`

**Interfaces:**
- Produces: crate `pki_core` (package `pki-core`, `license.workspace = true`). It depends on `asn1-core` (path), every pinned crate in Global Constraints, `sha1`, `sha2`, `md-5`, `chrono`, `thiserror`, `hex`. Dev-dependencies: `tempfile = "3"`.
- Produces (`lib.rs`):
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
  #[error("This {what} can't be read: {detail}.")]
  pub struct ParseError { pub what: &'static str, pub detail: String }
  ```
- Produces: the fixture files below, with these fixed properties. Every fixture has notBefore `20250101000000Z` and notAfter `20450101000000Z` unless stated, and subject `O=Rusty ASN.1 Tests, C=US` plus the CN shown.

| File | Content |
|---|---|
| `root.pem`, `root.key` | RSA 2048, CN=Rusty Test Root CA, self-signed sha256WithRSAEncryption; BC critical CA:TRUE; KU critical keyCertSign, cRLSign; SKI |
| `int.pem`, `int.key` | EC P-384, CN=Rusty Test Issuing CA, issued by root; BC critical CA:TRUE, pathlen:0; KU critical keyCertSign, cRLSign; SKI/AKI; CRLDP `http://crl.example.test/root.crl`; AIA caIssuers `http://ca.example.test/root.cer` |
| `leaf.pem` | EC P-256, CN=api.example.test, issued by int with ecdsa-with-SHA384, serial `0x4F1C930A7E22D108`; BC critical CA:FALSE; KU critical digitalSignature; EKU serverAuth, clientAuth; SAN `DNS:api.example.test, DNS:*.apps.example.test, IP:192.0.2.10, email:ops@example.test, URI:https://api.example.test/`; certificatePolicies 2.23.140.1.2.2; CRLDP `http://crl.example.test/int.crl`; AIA OCSP `http://ocsp.example.test`, caIssuers `http://ca.example.test/int.cer`; nsComment `Rusty test`; nsCertType server; non-critical `1.3.6.1.4.1.55555.1 = UTF8String "hello"` |
| `leaf.sha256`, `leaf.sha1` | `openssl x509 -fingerprint` output for leaf (one line, `sha256 Fingerprint=AA:BB:…`) |
| `leaf-revoked.pem` | like leaf, CN=revoked.example.test, serial `0x1001` |
| `leaf-critical-unknown.pem` | like leaf, CN=critical.example.test, with critical `1.3.6.1.4.1.55555.2 = NULL` |
| `int2.pem`, `leaf2.pem` | CA CN=Rusty Test Sub CA issued by int (BC CA:TRUE); leaf2 CN=deep.example.test issued by int2 (pathlen violation) |
| `int-policymap.pem`, `leaf-policymap.pem` | CA CN=Rusty Mapping CA issued by root with policyMappings `2.16.840.1.101.3.2.1.48.1:2.16.840.1.101.3.2.1.48.2`; leaf CN=mapped.example.test issued by it |
| `int-nc.pem`, `leaf-nc-ok.pem`, `leaf-nc-excluded.pem`, `leaf-nc-outside.pem` | CA CN=Rusty Constrained CA issued by root with critical nameConstraints `permitted;DNS:example.test, permitted;IP:192.0.2.0/255.255.255.0, permitted;email:.example.test, permitted;dirName:O=Rusty ASN.1 Tests,C=US, excluded;DNS:bad.example.test`; leaves with SAN `DNS:api.example.test, IP:192.0.2.5` / `DNS:bad.example.test` / `DNS:api.example.org` |
| `root.crl`, `int.crl` | lastUpdate `20250601000000Z`, nextUpdate `20450101000000Z`; root.crl empty; int.crl revokes `0x1001` with revocationDate `20250601000000Z`, reason keyCompromise |
| `int-stale.crl` | issued by int, nextUpdate `20260101000000Z`, no entries |
| `int-idp.crl` | issued by int, critical IDP `fullname = URI:http://crl.example.test/int.crl` (the leaves' CRLDP URI); revokes `0x1001` like int.crl |
| `int-idp-other.crl` | issued by int, critical IDP `fullname = URI:http://crl.example.test/other.crl`, no entries |
| `int-idp-ca-only.crl` | issued by int, critical IDP `onlyCA = TRUE` (no fullname), no entries |
| `int-idp-reasons.crl` | issued by int, critical IDP `fullname = URI:http://crl.example.test/int.crl`, `onlysomereasons = keyCompromise`, no entries |
| `bundle.pem` | PEM blocks in this order: root, leaf, int, leaf again |
| `chain.p7b` | `openssl crl2pkcs7 -nocrl` of leaf, int, root (DER) |
| `req.csr` | EC P-256 CSR, CN=req.example.test, `-addext subjectAltName=DNS:req.example.test` |
| `ocsp-req.der` | `openssl ocsp -issuer int.pem -cert leaf.pem -no_nonce -reqout` |
| `ocsp-good.der`, `ocsp-revoked.der` | responses signed by int for leaf (good) and leaf-revoked (revoked, keyCompromise), `-ndays 36500` |
| `ocsp-responder.pem`, `ocsp-delegated.der` | responder cert issued by int with EKU OCSPSigning; good response for leaf signed by it, `-ndays 36500` |
| `old-1950.pem` | RSA self-signed CN=Old 1950, notBefore `19500101120100Z` (UTCTime), notAfter `20450101000000Z` |
| `sig-*.pem` | self-signed CN=sig {alg}: `sig-rsa-sha1`, `sig-rsa-pss` (`-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32`, SHA-256), `sig-p256`, `sig-p384` (SHA-384), `sig-p521` (SHA-512), `sig-secp256k1`, `sig-brainpool256`, `sig-brainpool384` (SHA-384), `sig-ed25519`, `sig-ed448`, `sig-dsa` (2048/256, SHA-256) |
| `sig-p256-tampered.der` | DER of `sig-p256.pem` with its last byte XOR `0x01` |

- [ ] **Step 1: Add the crate and the pinned versions.** Root `Cargo.toml`: `members = ["crates/asn1-core", "crates/pki-core", "app"]`, and the Global Constraints versions in `[workspace.dependencies]`. `crates/pki-core/Cargo.toml` uses `.workspace = true` for each.
- [ ] **Step 2: Extend the guard (failing first)**

In `no_c_deps.rs`, add `"rustls "`, `"rustls-webpki "` and `"webpki-roots "` to the banned list, plus:

```rust
for required in ["pki-core ", "ureq ", "rustls-native-certs "] {
    assert!(tree.lines().any(|l| l.starts_with(required)), "{required}missing from the tree");
}
```

Run: `cargo test -p asn1-core --test no_c_deps`. Expected: FAIL before Step 1 is complete ("pki-core missing"), then PASS.
- [ ] **Step 3: Write `tools/gen_pki_fixtures.sh` and generate the fixtures.** The script is POSIX sh. It uses `${OPENSSL:-openssl}`, works in a `mktemp -d` directory, writes only to `crates/pki-core/tests/data/fixtures/`, and uses `-not_before/-not_after` (OpenSSL 3.4+), `openssl ca` with `-crl_lastupdate/-crl_nextupdate` and a hand-written `index.txt`, and `openssl ocsp` for the responses. The four `int-idp*.crl` files each use their own `crl_extensions` section with `issuingDistributionPoint = critical, @idp_x`, where the `[idp_x]` section uses OpenSSL's `fullname`, `onlyCA` and `onlysomereasons` keys (checked with OpenSSL 4.1.1). Keys stay in the temp dir, except `root.key` and `int.key`, which the cross-check test doesn't need but the OCSP regeneration does. Run it once and commit the outputs.
  Run: `sh tools/gen_pki_fixtures.sh && openssl verify -attime 1780272000 -CAfile crates/pki-core/tests/data/fixtures/root.pem -untrusted crates/pki-core/tests/data/fixtures/int.pem crates/pki-core/tests/data/fixtures/leaf.pem`
  Expected: `…/leaf.pem: OK` (1780272000 = 2026-06-01T00:00:00Z).
- [ ] **Step 4: Build.** Run: `cargo build -p pki-core && cargo test -p asn1-core --test no_c_deps`. Expected: PASS.
- [ ] **Step 5: Commit** `chore(pki): add pki-core crate, pinned RustCrypto deps, fixtures, TLS-free guard`

---

### Task 2: DER reader, times and names

**Files:**
- Create: `crates/pki-core/src/der_util.rs`, `src/time.rs`, `src/name.rs`, `src/oids.rs`

**Interfaces:**
- Produces (`der_util.rs`):
  - `pub struct Tlv<'a> { pub tag: u8, pub offset: usize, pub header_len: usize, pub value: &'a [u8], pub raw: &'a [u8] }`. `offset` is absolute within the buffer that `reader` was created on. Also `pub fn is_constructed(&self) -> bool` and `pub fn end(&self) -> usize`.
  - `pub struct DerReader<'a> { … }` with `new(buf: &'a [u8]) -> Self`, `sub(tlv: &Tlv<'a>) -> Self` (reads the TLV's value, keeping absolute offsets), `peek_tag(&self) -> Option<u8>`, `read(&mut self) -> Result<Tlv<'a>, ParseError>`, `read_tag(&mut self, tag: u8) -> Result<Tlv<'a>, ParseError>`, `read_optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, ParseError>`, `is_empty(&self) -> bool` and `expect_end(&self) -> Result<(), ParseError>`.
  - `pub fn integer_u32(tlv: &Tlv) -> Result<u32, ParseError>`, `pub fn oid(tlv: &Tlv) -> Result<const_oid::ObjectIdentifier, ParseError>`, `pub fn bit_string(tlv: &Tlv) -> Result<(u8, &[u8]), ParseError>` (unused bits, bytes), `pub fn boolean(tlv: &Tlv) -> Result<bool, ParseError>` (any non-zero byte is true).
  - Rules: single-byte tags only (low 5 bits ≠ 31, otherwise `ParseError`). Definite lengths of 1–4 bytes are accepted, including non-minimal ones. Indefinite length gives `ParseError` with detail `it uses an indefinite length`. A length past the buffer gives `it is cut off`. No `unwrap`, and no slicing without a bounds check.
- Produces (`time.rs`): `pub fn parse_utc_time(content: &[u8]) -> Result<DateTime<Utc>, ParseError>` (`YYMMDDHHMM[SS]Z`; `YY < 50` → 20YY, otherwise 19YY); `pub fn parse_generalized_time(content: &[u8]) -> Result<DateTime<Utc>, ParseError>` (`YYYYMMDDHHMMSS[.f+]Z`, fraction dropped); `pub fn read_time(tlv: &Tlv) -> Result<DateTime<Utc>, ParseError>` (dispatches on tag 0x17/0x18); `pub fn display(t: DateTime<Utc>) -> String` (`%Y-%m-%d %H:%M:%S UTC`). Offsets (`+hhmm`), a missing `Z` and out-of-range fields give `ParseError`.
- Produces (`name.rs`):
  - `pub struct Atv { pub oid: ObjectIdentifier, pub tag: u8, pub value: Vec<u8> }` with `pub fn text(&self) -> Option<String>` (UTF8String 12, PrintableString 19, IA5String 22, TeletexString 20 as Latin-1, BMPString 30 as UTF-16BE, UniversalString 28 as UTF-32BE).
  - `pub struct Rdn(pub Vec<Atv>)` and `pub struct Name { pub rdns: Vec<Rdn>, pub der: Vec<u8> }`, each deriving `Debug, Clone, PartialEq, Eq`. Here `PartialEq` is byte equality; use `matches` for RFC comparison.
  - `impl Name`:
    - `from_der(der: &[u8]) -> Result<Name, ParseError>`
    - `from_tlv(tlv: &Tlv) -> Result<Name, ParseError>`
    - `matches(&self, other: &Name) -> bool`
    - `is_within(&self, base: &Name) -> bool`: base's RDNs, pairwise `rdn_matches`, are a prefix of self's.
    - `display(&self) -> String`
    - `common_name(&self) -> Option<String>`
    - `email_addresses(&self) -> Vec<String>`: PKCS#9 emailAddress `1.2.840.113549.1.9.1`.
    - `is_empty(&self) -> bool`
  - `#[doc(hidden)] pub fn encode_for_test(rdns: &[&[(&str, u8, &str)]]) -> Vec<u8>` builds a Name's DER from `(dotted OID, string tag, value)` triples, for tests in this and later tasks.
- Produces (`oids.rs`): `pub const` `ObjectIdentifier`s for every OID named in this plan, grouped by comment (signature algorithms, key algorithms and curves, extensions, CRL and entry extensions, EKUs, access methods, attributes, `ANY_POLICY = 2.5.29.32.0`). Use `ObjectIdentifier::new_unwrap`.

**Name comparison (RFC 5280 §7.1, `matches`):**
- Two names match when they have the same number of RDNs and the RDNs match pairwise, in order.
- Two RDNs match when they hold the same number of ATVs and every ATV of one matches a distinct ATV of the other, in any order.
- Two ATVs match when their OIDs are equal and either of these holds:
  - Both tags are among 12/19/20/22/28/30 and both `text()` decode. Normalise each value by trimming leading and trailing whitespace, collapsing internal whitespace runs to one ASCII space, and applying `to_lowercase()`. The normalised values must be equal.
  - Otherwise, tag and value bytes are equal.

**Display:** RDNs in reverse order joined by `, `. Multi-valued RDNs are joined by ` + `. Short names: `CN` 2.5.4.3, `SERIALNUMBER` 2.5.4.5, `C` 2.5.4.6, `L` 2.5.4.7, `ST` 2.5.4.8, `STREET` 2.5.4.9, `O` 2.5.4.10, `OU` 2.5.4.11, `title` 2.5.4.12, `GN` 2.5.4.42, `SN` 2.5.4.4, `DC` 0.9.2342.19200300.100.1.25, `UID` 0.9.2342.19200300.100.1.1, `emailAddress` 1.2.840.113549.1.9.1; any other OID is shown dotted. Values that don't decode show as `#` + lowercase hex of the value. An empty name displays as `(empty name)`.

- [ ] **Step 1: Write failing tests** (inline `#[cfg(test)]` modules)

```rust
// time.rs
#[test] fn utc_time_pivot() {
    assert_eq!(display(parse_utc_time(b"500101120100Z").unwrap()), "1950-01-01 12:01:00 UTC");
    assert_eq!(display(parse_utc_time(b"491231235959Z").unwrap()), "2049-12-31 23:59:59 UTC");
}
#[test] fn generalized_time_fraction_and_rejections() {
    assert_eq!(display(parse_generalized_time(b"20500101120100.123Z").unwrap()), "2050-01-01 12:01:00 UTC");
    for bad in [&b"20500101120100+0100"[..], b"2050010112", b"20501301000000Z"] { assert!(parse_generalized_time(bad).is_err()); }
}
// name.rs
const CN: &str = "2.5.4.3"; const O: &str = "2.5.4.10"; const C: &str = "2.5.4.6";
fn n(rdns: &[&[(&str, u8, &str)]]) -> Name { Name::from_der(&encode_for_test(rdns)).unwrap() }
#[test] fn display_reverses_rdns() {
    assert_eq!(n(&[&[(C, 19, "US")], &[(O, 12, "Example Corp")], &[(CN, 12, "api.example.com")]]).display(),
               "CN=api.example.com, O=Example Corp, C=US");
}
#[test] fn names_match_ignoring_case_whitespace_and_string_type() {
    let a = n(&[&[(C, 19, "US")], &[(CN, 19, "Good  CA ")]]);
    let b = n(&[&[(C, 19, "us")], &[(CN, 12, "good ca")]]);
    assert!(a.matches(&b));
}
#[test] fn rdn_order_matters_but_atv_order_does_not() {
    assert!(!n(&[&[(C, 19, "US")], &[(O, 19, "X")]]).matches(&n(&[&[(O, 19, "X")], &[(C, 19, "US")]])));
    assert!(n(&[&[(C, 19, "US"), (O, 19, "X")]]).matches(&n(&[&[(O, 19, "X"), (C, 19, "US")]])));
}
#[test] fn is_within_is_rdn_prefix() {
    let base = n(&[&[(C, 19, "US")], &[(O, 19, "Rusty ASN.1 Tests")]]);
    assert!(n(&[&[(C, 19, "US")], &[(O, 19, "rusty asn.1 tests")], &[(CN, 12, "x")]]).is_within(&base));
    assert!(!n(&[&[(C, 19, "US")], &[(CN, 12, "x")]]).is_within(&base));
}
#[test] fn reader_rejects_indefinite_and_truncated() {
    assert!(DerReader::new(&[0x30, 0x80, 0, 0]).read().is_err());
    assert!(DerReader::new(&[0x30, 0x05, 0x02]).read().is_err());
}
```

- [ ] **Step 2: Run and confirm they fail.** Run: `cargo test -p pki-core`. Expected: FAIL (items not defined).
- [ ] **Step 3: Implement `der_util.rs`, `time.rs`, `name.rs` and `oids.rs` as specified.**
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(pki): DER reader, RFC 5280 names and times`

---

### Task 3: Certificates, CRLs, CSRs, keys and algorithms

**Files:**
- Create: `crates/pki-core/src/alg.rs`, `src/key.rs`, `src/cert.rs`, `src/crl.rs`, `src/csr.rs`

**Interfaces:**
- Consumes: `DerReader`, `Tlv`, `Name`, `read_time`, `oids::*` (Task 2).
- Produces (`alg.rs`): `pub struct AlgorithmId { pub oid: ObjectIdentifier, pub params: Option<Vec<u8>> }`. `params` is the full TLV of the parameters; an explicit NULL is kept as `Some(vec![5, 0])`. Also `pub fn read_algorithm(tlv: &Tlv) -> Result<AlgorithmId, ParseError>` and `pub fn signature_algorithm_name(alg: &AlgorithmId) -> String`. The names returned are `sha1WithRSAEncryption`, `sha224WithRSAEncryption`, `sha256WithRSAEncryption`, `sha384WithRSAEncryption`, `sha512WithRSAEncryption`, `md5WithRSAEncryption`, `RSASSA-PSS (SHA-256)` (with the hash from the parameters), `ecdsa-with-SHA1`, `ecdsa-with-SHA224`, `ecdsa-with-SHA256`, `ecdsa-with-SHA384`, `ecdsa-with-SHA512`, `Ed25519`, `Ed448`, `dsa-with-SHA1`, `dsa-with-SHA224` and `dsa-with-SHA256`; anything else is dotted.
- Produces (`key.rs`):
  - `pub enum Curve { P256, P384, P521, Secp256k1, BrainpoolP256r1, BrainpoolP384r1, BrainpoolP512r1, Other(String) }`, with `name()` returning `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP384r1`, `brainpoolP512r1`, or the dotted OID.
  - `pub enum KeyKind { Rsa { bits: usize }, Ec { curve: Curve }, Ed25519, Ed448, X25519, X448, Dsa { bits: Option<usize> }, Unknown { oid: String } }`
  - `pub struct Spki { pub der: Vec<u8>, pub algorithm: AlgorithmId, pub key: Vec<u8> }`. `key` is the BIT STRING content after the unused-bits byte, which must be 0.
  - `impl Spki`:
    - `from_tlv(&Tlv) -> Result<Spki, ParseError>`
    - `kind(&self) -> KeyKind`: RSA bits from the modulus with leading zeros stripped; DSA bits from `p`, or `None` when the parameters are absent.
    - `describe(&self) -> String`: `RSA 2048`, `EC P-256`, `Ed25519`, `Ed448`, `X25519`, `DSA 2048`, `DSA (inherited parameters)`, or `Unknown key ({oid})`.
    - `key_sha1(&self) -> [u8; 20]`
  - `pub struct DsaParams { pub p: Vec<u8>, pub q: Vec<u8>, pub g: Vec<u8> }` and `pub fn dsa_params(spki: &Spki) -> Option<DsaParams>`.
- Produces (`cert.rs`):
  - `pub struct Extension { pub oid: ObjectIdentifier, pub critical: bool, pub value: Vec<u8>, pub range: std::ops::Range<usize> }`. `range` is the Extension TLV within the owning object's DER.
  - `pub struct Certificate { pub der: Vec<u8>, pub tbs_range: Range<usize>, pub version: u8, pub serial: Vec<u8>, pub tbs_signature_alg: AlgorithmId, pub issuer: Name, pub subject: Name, pub not_before: DateTime<Utc>, pub not_after: DateTime<Utc>, pub spki: Spki, pub extensions: Vec<Extension>, pub signature_alg: AlgorithmId, pub signature: Vec<u8> }`. `version` is 1–3. `serial` is the INTEGER content bytes exactly as encoded (negative and long serials are allowed).
  - `pub enum CertRole { RootCa, IntermediateCa, EndEntity, SelfSigned }` with `icon(self) -> &'static str` (`cert-root-ca`, `cert-intermediate-ca`, `cert-end-entity`, `cert-self-signed`) and `label(self) -> &'static str` (`Root CA`, `Intermediate CA`, `End entity`, `Self-signed`).
  - `impl Certificate`:
    - `from_der(der: &[u8]) -> Result<Certificate, ParseError>`
    - `tbs(&self) -> &[u8]`
    - `extension(&self, oid: &ObjectIdentifier) -> Option<&Extension>`
    - `is_self_issued(&self) -> bool`: `subject.matches(&issuer)`.
    - `fingerprint_sha256(&self) -> [u8; 32]` and `fingerprint_sha1(&self) -> [u8; 20]`
    - `serial_hex(&self) -> String`: uppercase, colon-separated, as encoded.
    - `display_name(&self) -> String`: the CN, else the first SAN dNSName (Task 4), else `subject.display()`, else `Unnamed certificate`.
    - `role(&self) -> CertRole` (filled in Task 4, once `basic_constraints` exists).
  - `pub fn colon_hex(bytes: &[u8]) -> String`
- Produces (`crl.rs`):
  - `pub enum RevocationReason { Unspecified, KeyCompromise, CaCompromise, AffiliationChanged, Superseded, CessationOfOperation, CertificateHold, RemoveFromCrl, PrivilegeWithdrawn, AaCompromise }` with `label()`: `unspecified`, `key compromise`, `CA compromise`, `affiliation changed`, `superseded`, `cessation of operation`, `certificate hold`, `remove from CRL`, `privilege withdrawn`, `AA compromise`.
  - `pub struct CrlEntry { pub serial: Vec<u8>, pub revocation_date: DateTime<Utc>, pub extensions: Vec<Extension>, pub range: Range<usize> }` with `reason(&self) -> Option<RevocationReason>` and `invalidity_date(&self) -> Option<DateTime<Utc>>`.
  - `pub struct Crl { pub der: Vec<u8>, pub tbs_range: Range<usize>, pub version: u8, pub tbs_signature_alg: AlgorithmId, pub issuer: Name, pub this_update: DateTime<Utc>, pub next_update: Option<DateTime<Utc>>, pub entries: Vec<CrlEntry>, pub extensions: Vec<Extension>, pub signature_alg: AlgorithmId, pub signature: Vec<u8> }`
  - `impl Crl`:
    - `from_der`
    - `tbs`
    - `extension`
    - `crl_number(&self) -> Option<String>`: decimal.
    - `find(&self, serial: &[u8]) -> Option<&CrlEntry>`: a binary search over an index built at parse time, entry indices sorted by serial bytes. Add a private field `index: Vec<u32>`.
    - `fingerprint_sha256`
- Produces (`csr.rs`): `pub struct Attribute { pub oid: ObjectIdentifier, pub values: Vec<Vec<u8>> }` (raw value TLVs); `pub struct Csr { pub der: Vec<u8>, pub info_range: Range<usize>, pub version: u8, pub subject: Name, pub spki: Spki, pub attributes: Vec<Attribute>, pub signature_alg: AlgorithmId, pub signature: Vec<u8> }`. `impl Csr` has `from_der`, `info(&self) -> &[u8]`, and `requested_extensions(&self) -> Result<Vec<Extension>, ParseError>` (from attribute `1.2.840.113549.1.9.14`; `range` is relative to `der`).

**Parsing rules:**
- `from_der` accepts exactly one top-level SEQUENCE with no trailing bytes.
- Certificate version `[0]` is absent (v1) or INTEGER 0–2. issuerUniqueID `[1]` and subjectUniqueID `[2]` are skipped.
- Extensions `[3]`: a duplicate OID gives `ParseError` with detail `it has two {dotted} extensions`. `critical` defaults to false.
- The signature BIT STRING must have 0 unused bits.
- CRL version: absent is v1, INTEGER 1 is v2.
- The `what` in `ParseError` is `certificate`, `CRL` or `certificate request`.

- [ ] **Step 1: Write failing tests** (`#[cfg(test)]` in each file; a shared test helper `fn fixture(name: &str) -> Vec<u8>` reads `tests/data/fixtures/{name}` through `asn1_core::input::decode_input(..).bytes`, and `fn sample(name: &str) -> Vec<u8>` does the same for `assets/samples/{name}`; put both in a `#[cfg(test)] pub(crate) mod test_util` in `lib.rs`)

```rust
#[test] fn leaf_fields() {
    let c = Certificate::from_der(&fixture("leaf.pem")).unwrap();
    assert_eq!(c.version, 3);
    assert_eq!(c.serial_hex(), "4F:1C:93:0A:7E:22:D1:08");
    assert_eq!(c.subject.common_name().as_deref(), Some("api.example.test"));
    assert_eq!(c.issuer.common_name().as_deref(), Some("Rusty Test Issuing CA"));
    assert_eq!(crate::time::display(c.not_before), "2025-01-01 00:00:00 UTC");
    assert_eq!(c.spki.describe(), "EC P-256");
    assert_eq!(signature_algorithm_name(&c.signature_alg), "ecdsa-with-SHA384");
    let want = std::fs::read_to_string(fixture_path("leaf.sha256")).unwrap();
    assert!(want.trim().ends_with(&colon_hex(&c.fingerprint_sha256())));
    assert_eq!(&c.der[c.tbs_range.clone()], c.tbs());
}
#[test] fn parses_1950_utctime() {
    let c = Certificate::from_der(&fixture("old-1950.pem")).unwrap();
    assert_eq!(crate::time::display(c.not_before), "1950-01-01 12:01:00 UTC");
}
#[test] fn key_descriptions() {
    for (f, want) in [("root.pem", "RSA 2048"), ("int.pem", "EC P-384"), ("sig-ed25519.pem", "Ed25519"),
                      ("sig-ed448.pem", "Ed448"), ("sig-dsa.pem", "DSA 2048"), ("sig-brainpool256.pem", "EC brainpoolP256r1")] {
        assert_eq!(Certificate::from_der(&fixture(f)).unwrap().spki.describe(), want, "{f}");
    }
}
#[test] fn crl_entries_and_reason() {
    let crl = Crl::from_der(&fixture("int.crl")).unwrap();
    assert_eq!(crl.entries.len(), 1);
    let e = crl.find(&[0x10, 0x01]).unwrap();
    assert_eq!(e.reason(), Some(RevocationReason::KeyCompromise));
    assert!(crl.find(&[0x10, 0x02]).is_none());
}
#[test] fn csr_requested_san() {
    let csr = Csr::from_der(&fixture("req.csr")).unwrap();
    assert_eq!(csr.subject.common_name().as_deref(), Some("req.example.test"));
    assert!(csr.requested_extensions().unwrap().iter().any(|e| e.oid == crate::oids::SUBJECT_ALT_NAME));
}
#[test] fn cert_parse_never_panics_on_prefix_or_flip() {
    let der = fixture("leaf.pem");
    for n in 0..der.len() { let _ = Certificate::from_der(&der[..n]); let _ = Crl::from_der(&der[..n]); let _ = Csr::from_der(&der[..n]); }
    for i in 0..der.len() { let mut d = der.clone(); d[i] ^= 0xFF; let _ = Certificate::from_der(&d); }
}
```

- [ ] **Step 2: Run and confirm they fail.** Run: `cargo test -p pki-core`. Expected: FAIL.
- [ ] **Step 3: Implement `alg.rs`, `key.rs`, `cert.rs`, `crl.rs` and `csr.rs`.** Use `sha1`/`sha2` for fingerprints. RSA modulus bits come from parsing the RSAPublicKey SEQUENCE in `spki.key` with `DerReader`.
- [ ] **Step 4: Run the tests.** Expected: PASS. Also run `cargo test -p pki-core -- --ignored` if you added a timing test. The bundled `assets/samples/X509_CRL.crl` must parse with 21,849 entries in under 1 s in a debug build (`crl_sample_parses`).
- [ ] **Step 5: Commit** `feat(pki): parse certificates, CRLs and CSRs with exact byte ranges`

---

### Task 4: Extensions: typed accessors and display

**Files:**
- Create: `crates/pki-core/src/ext.rs`; modify: `src/cert.rs` (accessors, `role`)

**Interfaces:**
- Consumes: `Certificate`, `Extension`, `Name`, `oids` (Tasks 2–3).
- Produces (`ext.rs`, all `Debug, Clone, PartialEq`):
  - `pub struct BasicConstraints { pub ca: bool, pub path_len: Option<u32> }`
  - `pub struct KeyUsage(pub u16)`. Bit `i` is the RFC 5280 bit `i` (`0` digitalSignature … `8` decipherOnly). Also `has(&self, bit: u8) -> bool` and `labels(&self) -> Vec<&'static str>`: `Digital signature`, `Non-repudiation`, `Key encipherment`, `Data encipherment`, `Key agreement`, `Certificate signing`, `CRL signing`, `Encipher only`, `Decipher only`.
  - `pub enum GeneralName { Dns(String), Email(String), Uri(String), Ip(Vec<u8>), Directory(Name), Other(&'static str) }`. `Other` holds `otherName`, `x400Address`, `ediPartyName` or `registeredID`.
  - `pub enum Constraint { Dns(String), Email(String), Uri(String), Ip { addr: Vec<u8>, mask: Vec<u8> }, Directory(Name), Other(&'static str) }`
  - `pub struct NameConstraints { pub permitted: Vec<Constraint>, pub excluded: Vec<Constraint>, pub has_min_max: bool }`. `has_min_max` is true when any subtree has `minimum ≠ 0` or a `maximum`.
  - `pub struct Policy { pub oid: ObjectIdentifier, pub qualifiers: Vec<String> }`. Qualifiers are display text only: `CPS: {uri}` / `Notice: {text}`, decoded leniently. explicitText over 200 characters is accepted.
  - `pub struct DistributionPoint { pub urls: Vec<String>, pub names: Vec<GeneralName>, pub relative_name: bool, pub has_reasons: bool, pub has_crl_issuer: bool }`
  - `pub enum AccessMethod { Ocsp, CaIssuers, Other(ObjectIdentifier) }` and `pub struct AccessDescription { pub method: AccessMethod, pub location: GeneralName }`
  - `pub struct ExtDisplay { pub oid: String, pub name: Option<&'static str>, pub critical: bool, pub summary: String, pub details: Vec<(String, String)>, pub error: Option<String> }`
  - `pub fn describe(ext: &Extension) -> ExtDisplay`
- Produces (`impl Certificate`, each `-> Result<Option<T>, ParseError>`): `basic_constraints`, `key_usage`, `ext_key_usage` (`Vec<ObjectIdentifier>`), `subject_alt_names` (`Vec<GeneralName>`), `name_constraints`, `policies` (`Vec<Policy>`), `crl_distribution_points` (`Vec<DistributionPoint>`), `authority_info_access` (`Vec<AccessDescription>`). Plus `subject_key_id(&self) -> Option<Vec<u8>>` and `authority_key_id(&self) -> Option<Vec<u8>>` (keyIdentifier only). `role()` now uses `basic_constraints`.
- Produces (`impl Certificate`): `issuer_alt_names(&self) -> Result<Option<Vec<GeneralName>>, ParseError>`.
- Produces (`ext.rs`): `pub struct Idp { pub full_names: Option<Vec<GeneralName>>, pub relative_name: bool, pub only_user: bool, pub only_ca: bool, pub only_some_reasons: bool, pub indirect: bool, pub only_attribute: bool }`. `full_names` is `Some` when `distributionPoint` is a fullName, and `relative_name` is true when it is nameRelativeToCRLIssuer.
- Produces (`impl Crl`): `issuing_distribution_point(&self) -> Result<Option<Idp>, ParseError>`, `is_delta(&self) -> bool`.

**Decoding:**
- Use `x509_cert::ext::pkix::{BasicConstraints, KeyUsage, ExtendedKeyUsage, SubjectAltName, NameConstraints, CertificatePolicies, CrlDistributionPoints, AuthorityInfoAccessSyntax, SubjectKeyIdentifier, AuthorityKeyIdentifier, PolicyMappings, PolicyConstraints, InhibitAnyPolicy, crl::dp::IssuingDistributionPoint, CrlNumber, CrlReason}` with `der::Decode::from_der(&ext.value)`.
- Convert every x509-cert `Name` to ours with `Name::from_der(&name.to_der()?)`.
- iPAddress constraints are 8 bytes (IPv4 address + mask) or 32 bytes (IPv6); any other length gives `ParseError`.
- Netscape extensions are decoded by hand: cert type `2.16.840.1.113730.1.1` is a BIT STRING with bits `SSL client`, `SSL server`, `S/MIME`, `Object signing`, `Reserved`, `SSL CA`, `S/MIME CA`, `Object signing CA`. `…1.2`/`.3`/`.4`/`.7`/`.8`/`.12`/`.13` are IA5Strings with names `Netscape base URL`, `Netscape revocation URL`, `Netscape CA revocation URL`, `Netscape renewal URL`, `Netscape CA policy URL`, `Netscape SSL server name`, `Netscape comment`.

**Display names and summaries (`describe`)** — `name` / one-line `summary`:

| Extension | name | summary |
|---|---|---|
| basicConstraints | `Basic constraints` | `Not a CA` · `CA, no path length limit` · `CA, path length {n}` |
| keyUsage | `Key usage` | labels joined by `, ` |
| extKeyUsage | `Extended key usage` | `TLS server`, `TLS client`, `Code signing`, `Email protection`, `Time stamping`, `OCSP signing`, `Any purpose`, else dotted; joined by `, ` |
| subjectAltName / issuerAltName | `Subject alternative name` / `Issuer alternative name` | `DNS: a, IP: 192.0.2.10, Email: x, URI: y, DN: CN=…` (IPv6 in RFC 5952 form via `std::net::Ipv6Addr`) |
| subjectKeyIdentifier / authorityKeyIdentifier | `Subject key identifier` / `Authority key identifier` | colon hex of the key id |
| cRLDistributionPoints / freshestCRL | `CRL distribution points` / `Freshest CRL` | URLs joined by `, ` |
| authorityInfoAccess / subjectInfoAccess | `Authority info access` / `Subject info access` | `OCSP: url, CA issuers: url` |
| certificatePolicies | `Certificate policies` | dotted OIDs joined by `, ` (`anyPolicy` for 2.5.29.32.0) |
| policyMappings / policyConstraints / inhibitAnyPolicy | `Policy mappings` / `Policy constraints` / `Inhibit any policy` | `{issuer} → {subject}`, … / `Require explicit policy after {n}, inhibit mapping after {m}` / `After {n} certificates` |
| nameConstraints | `Name constraints` | `Permitted: …; excluded: …` (`DNS: x`, `IP: 192.0.2.0/24`, `Email: x`, `URI: x`, `DN: …`) |
| CT SCTs 1.3.6.1.4.1.11129.2.4.2 | `Certificate transparency` | `Signed certificate timestamps` |
| OCSP no check 1.3.6.1.5.5.7.48.1.5 | `OCSP no check` | `Present` |
| privateKeyUsagePeriod 2.5.29.16 | `Private key usage period` | `{from} to {to}` |
| CRL number / delta CRL indicator / IDP | `CRL number` / `Delta CRL indicator` / `Issuing distribution point` | decimal / `Base CRL {n}` / URLs and flags |
| CRL entry reason / invalidity date / certificate issuer | `Reason` / `Invalidity date` / `Certificate issuer` | reason label / date / names |
| Netscape (above) | as listed | type bits joined by `, ` / the string |
| anything else | `None` | first 32 value bytes as uppercase hex, `…` when longer |

`details` lists every decoded item on its own row (for example `("DNS", "api.example.test")`). `error` is set, with `summary` = `This extension can't be read.`, when decoding fails.

- [ ] **Step 1: Write failing tests**

```rust
fn cert(f: &str) -> Certificate { Certificate::from_der(&fixture(f)).unwrap() }
fn summary(c: &Certificate, oid: ObjectIdentifier) -> (bool, String) {
    let d = describe(c.extension(&oid).unwrap()); (d.critical, d.summary)
}
#[test] fn leaf_extension_summaries() {
    let c = cert("leaf.pem");
    assert_eq!(summary(&c, oids::BASIC_CONSTRAINTS), (true, "Not a CA".into()));
    assert_eq!(summary(&c, oids::KEY_USAGE), (true, "Digital signature".into()));
    assert_eq!(summary(&c, oids::EXT_KEY_USAGE).1, "TLS server, TLS client");
    assert_eq!(summary(&c, oids::SUBJECT_ALT_NAME).1,
        "DNS: api.example.test, DNS: *.apps.example.test, IP: 192.0.2.10, Email: ops@example.test, URI: https://api.example.test/");
    assert_eq!(summary(&c, oids::AUTHORITY_INFO_ACCESS).1, "OCSP: http://ocsp.example.test, CA issuers: http://ca.example.test/int.cer");
    assert_eq!(summary(&c, oids::CRL_DISTRIBUTION_POINTS).1, "http://crl.example.test/int.crl");
    assert_eq!(summary(&c, oids::NETSCAPE_COMMENT).1, "Rusty test");
    assert_eq!(summary(&c, oids::NETSCAPE_CERT_TYPE).1, "SSL server");
    let unknown = describe(c.extension(&"1.3.6.1.4.1.55555.1".parse().unwrap()).unwrap());
    assert!(unknown.name.is_none() && !unknown.critical && unknown.summary.starts_with("0C05"));
}
#[test] fn ca_accessors_and_roles() {
    assert_eq!(cert("int.pem").basic_constraints().unwrap(), Some(BasicConstraints { ca: true, path_len: Some(0) }));
    assert_eq!(cert("int.pem").role(), CertRole::IntermediateCa);
    assert_eq!(cert("root.pem").role(), CertRole::RootCa);
    assert_eq!(cert("leaf.pem").role(), CertRole::EndEntity);
    assert_eq!(cert("leaf.pem").display_name(), "api.example.test");
}
#[test] fn name_constraints_decode() {
    let nc = cert("int-nc.pem").name_constraints().unwrap().unwrap();
    assert!(nc.permitted.contains(&Constraint::Dns("example.test".into())));
    assert!(nc.permitted.contains(&Constraint::Ip { addr: vec![192, 0, 2, 0], mask: vec![255, 255, 255, 0] }));
    assert_eq!(nc.excluded, vec![Constraint::Dns("bad.example.test".into())]);
}
#[test] fn idp_decodes() {
    let digicert = Crl::from_der(&sample("X509_CRL.crl")).unwrap().issuing_distribution_point().unwrap().unwrap();
    assert_eq!(digicert.full_names.as_ref().unwrap().len(), 2);
    assert!(!digicert.relative_name && !digicert.only_user && !digicert.only_ca && !digicert.only_some_reasons && !digicert.indirect && !digicert.only_attribute);
    let idp = |f: &str| Crl::from_der(&fixture(f)).unwrap().issuing_distribution_point().unwrap().unwrap();
    assert!(idp("int-idp-ca-only.crl").only_ca && idp("int-idp-ca-only.crl").full_names.is_none());
    assert!(idp("int-idp-reasons.crl").only_some_reasons);
    assert!(Crl::from_der(&fixture("int.crl")).unwrap().issuing_distribution_point().unwrap().is_none());
}
```

- [ ] **Step 2: Run and confirm they fail.** Then **Step 3: Implement**, **Step 4: confirm they pass** (`cargo test -p pki-core ext::`).
- [ ] **Step 5: Commit** `feat(pki): decode and describe X.509 extensions`

---

### Task 5: Extracting PKI objects from documents

**Files:**
- Create: `crates/pki-core/src/source.rs`

**Interfaces:**
- Consumes: `Certificate`, `Crl`, `Csr`, `DerReader` (Tasks 2–3).
- Produces:
  - `pub enum PkiObject { Certificate(Arc<Certificate>), Crl(Arc<Crl>), Csr(Arc<Csr>) }` with `kind_label(&self) -> &'static str` (`Certificate`, `CRL`, `Certificate request`) and `display_name(&self) -> String` (a certificate's `display_name`, a CRL's issuer CN or DN, a CSR's subject CN or DN).
  - `pub struct Item { pub object: PkiObject, pub offset: usize, pub len: usize, pub in_pkcs7: bool }`. `offset..offset+len` is the object's DER within the bytes passed in.
  - `pub struct Extracted { pub items: Vec<Item>, pub pkcs12: bool, pub problems: Vec<String> }`, with `certificates(&self) -> impl Iterator<Item = &Arc<Certificate>>`, `crls(&self) -> …`, `is_empty(&self) -> bool` (no items and not pkcs12), and `segment_label(&self) -> Option<&'static str>`.
  - `segment_label` returns `None` when empty, `Some("Certificate")` for exactly one certificate and nothing else, `Some("Request")` for one CSR only, `Some("CRL")` for one CRL only, and `Some("Certificates")` otherwise (including PKCS#12).
  - `pub fn extract(der: &[u8]) -> Extracted`
  - `pub fn extract_input(raw: &[u8]) -> Result<Extracted, asn1_core::input::InputError>`: `decode_input` then `extract`, for anchor files and fetched bodies.

**Rules for `extract`:**
- Walk the top-level TLVs one after another (PEM bundles reach here as concatenated DER). Stop at the first unreadable header or at all-zero padding.
- For each top-level SEQUENCE, try in order: Certificate, CRL, CSR, PKCS#7, PFX.
  - **PKCS#7:** ContentInfo whose contentType is signedData `1.2.840.113549.1.7.2`. Walk `[0] EXPLICIT → SignedData`, skip version, digestAlgorithms and encapContentInfo. Each SEQUENCE element of `certificates [0] IMPLICIT` becomes a Certificate item (other CertificateChoices are skipped), and each element of `crls [1] IMPLICIT` becomes a CRL item, all with `in_pkcs7 = true` and absolute offsets.
  - **PFX:** a SEQUENCE whose first element is INTEGER 3 and whose second is a ContentInfo of type data `1.2.840.113549.1.7.1`. This sets `pkcs12 = true` and adds no items.
- A PKCS#7 certificate or CRL that fails to parse adds the problem `{ParseError} (at offset {offset})`. Top-level elements that match nothing are ignored silently.

- [ ] **Step 1: Write failing tests**

```rust
use crate::test_util::{fixture, sample};
#[test] fn pem_bundle_items_with_offsets() {
    let der = fixture("bundle.pem"); let x = extract(&der);
    assert_eq!(x.items.len(), 4);
    assert_eq!(x.certificates().map(|c| c.display_name()).collect::<Vec<_>>(),
               ["Rusty Test Root CA", "api.example.test", "Rusty Test Issuing CA", "api.example.test"]);
    for it in &x.items { assert_eq!(Certificate::from_der(&der[it.offset..it.offset + it.len]).is_ok(), true); }
    assert_eq!(x.segment_label(), Some("Certificates"));
}
#[test] fn pkcs7_certs() {
    let der = fixture("chain.p7b"); let x = extract(&der);
    assert_eq!(x.certificates().count(), 3);
    assert!(x.items.iter().all(|i| i.in_pkcs7 && der[i.offset] == 0x30));
    assert_eq!(extract(&sample("PKCS7_Certs.p7b")).certificates().count(), 3);
}
#[test] fn single_objects_and_pkcs12() {
    assert_eq!(extract(&fixture("leaf.pem")).segment_label(), Some("Certificate"));
    assert_eq!(extract(&fixture("req.csr")).segment_label(), Some("Request"));
    assert_eq!(extract(&sample("X509_CRL.crl")).segment_label(), Some("CRL"));
    let p12 = extract(&sample("PKCS12.pfx")); assert!(p12.pkcs12 && p12.items.is_empty());
    assert!(extract(&sample("PKCS8_RSA_PRIVATE.pem")).is_empty());
    assert!(extract(b"\x89PNG\r\n\x1a\n").is_empty());
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**, and **Step 5: Commit** `feat(pki): extract certificates, CRLs and CSRs from bundles and PKCS#7`

---

### Task 6: Signature verification

**Files:**
- Create: `crates/pki-core/src/sig.rs`; modify: `src/csr.rs` (`verify_self_signature`)

**Interfaces:**
- Consumes: `AlgorithmId`, `Spki`, `DsaParams`, `dsa_params`, `oids` (Task 3).
- Produces:
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum SigOutcome { Valid, Invalid, Unsupported(String) }`
  - `pub fn verify(alg: &AlgorithmId, message: &[u8], signature: &[u8], key: &Spki, inherited: Option<&DsaParams>) -> SigOutcome`
  - `impl Csr { pub fn verify_self_signature(&self) -> SigOutcome }`
  - `impl Certificate { pub fn verify_self_signature(&self) -> SigOutcome }` (used for self-signed roots)

**Algorithm table** (anything not listed → `Unsupported(format!("Rusty ASN.1 can't check {name} signatures."))` with `name` = `signature_algorithm_name`):

| Signature OID | Key | How |
|---|---|---|
| sha1/224/256/384/512WithRSAEncryption | rsaEncryption | hash the message, then `rsa::PublicKey::verify(Pkcs1v15Sign::new::<H>(), &digest, sig)`; key via `rsa::pkcs1::DecodeRsaPublicKey::from_pkcs1_der(&spki.key)` |
| md2/md5WithRSAEncryption | any | `Unsupported("MD5 and MD2 signatures are broken, so Rusty ASN.1 doesn't accept them.")` |
| RSASSA-PSS `1.2.840.113549.1.1.10` | rsaEncryption or RSASSA-PSS | parse RSASSA-PSS-params: hashAlgorithm (default SHA-1), maskGenAlgorithm MGF1 (default MGF1-SHA-1), saltLength (default 20), trailerField (must be 1). The MGF1 hash must equal the hash, otherwise Unsupported. `PublicKey::verify(Pss::<H>::new_with_salt(salt), &digest, sig)`. A PSS key's own parameters that differ from the signature's → `Invalid` |
| ecdsa-with-SHA1/224/256/384/512 | id-ecPublicKey namedCurve P-256/P-384/P-521/secp256k1/brainpoolP256r1/brainpoolP384r1 | `VerifyingKey::from_sec1_bytes(&spki.key)`, `Signature::from_der(sig)`, `verify_prehash(&digest)`. **secp256k1: `normalize_s()` the signature first** (k256 rejects high-S; X.509 doesn't require low-S). A digest shorter than half the field size → `Unsupported("{hash} is too short for {curve}.")`. Brainpool via `ecdsa::VerifyingKey::<bp256::BrainpoolP256r1>` / `<bp384::BrainpoolP384r1>`. Other curves → Unsupported |
| Ed25519 `1.3.101.112` | Ed25519 | `ed25519_dalek::VerifyingKey::from_bytes` (32-byte key), `verify_strict(message, &sig)`; params must be absent |
| Ed448 `1.3.101.113` | Ed448 | `Unsupported("Rusty ASN.1 can't check Ed448 signatures.")` |
| dsa-with-SHA1/224/256 | id-dsa | parameters from the key, else `inherited`, else `Unsupported("The DSA key has no parameters and none were inherited from its issuer.")`. Build `dsa::Components::from_components(p, q, g)` and `VerifyingKey::from_components(components, y)` from `crypto_bigint::BoxedUint::from_be_slice_vartime` (leading zero bytes stripped); signature `Dss-Sig-Value` → `dsa::Signature::from_components(r, s)`; `verify_prehash(&digest)` |
| any | key type that doesn't fit the algorithm | `Invalid` |

Any decoding error of a key or signature value → `Invalid`.

- [ ] **Step 1: Write failing tests**

```rust
fn self_check(f: &str) -> SigOutcome {
    let c = Certificate::from_der(&fixture(f)).unwrap();
    verify(&c.signature_alg, c.tbs(), &c.signature, &c.spki, None)
}
#[test] fn every_supported_algorithm_verifies() {
    for f in ["sig-rsa-sha1.pem", "sig-rsa-pss.pem", "sig-p256.pem", "sig-p384.pem", "sig-p521.pem", "sig-secp256k1.pem",
              "sig-brainpool256.pem", "sig-brainpool384.pem", "sig-ed25519.pem", "sig-dsa.pem", "root.pem"] {
        assert_eq!(self_check(f), SigOutcome::Valid, "{f}");
    }
}
#[test] fn tampered_is_invalid_and_ed448_unsupported() {
    let c = Certificate::from_der(&std::fs::read(fixture_path("sig-p256-tampered.der")).unwrap()).unwrap();
    assert_eq!(verify(&c.signature_alg, c.tbs(), &c.signature, &c.spki, None), SigOutcome::Invalid);
    assert_eq!(self_check("sig-ed448.pem"), SigOutcome::Unsupported("Rusty ASN.1 can't check Ed448 signatures.".into()));
}
#[test] fn chain_signatures() {
    let (leaf, int) = (Certificate::from_der(&fixture("leaf.pem")).unwrap(), Certificate::from_der(&fixture("int.pem")).unwrap());
    assert_eq!(verify(&leaf.signature_alg, leaf.tbs(), &leaf.signature, &int.spki, None), SigOutcome::Valid);
    assert_eq!(verify(&leaf.signature_alg, leaf.tbs(), &leaf.signature, &leaf.spki, None), SigOutcome::Invalid);
}
#[test] fn secp256k1_high_s_accepted() { /* parse sig-secp256k1.pem, replace s by n − s (k256 Scalar::negate), re-encode DER, expect Valid */ }
#[test] fn dsa_parameter_inheritance() {
    let c = Certificate::from_der(&fixture("sig-dsa.pem")).unwrap();
    let params = crate::key::dsa_params(&c.spki).unwrap();
    let mut bare = c.spki.clone(); bare.algorithm.params = None;
    assert_eq!(verify(&c.signature_alg, c.tbs(), &c.signature, &bare, Some(&params)), SigOutcome::Valid);
    assert!(matches!(verify(&c.signature_alg, c.tbs(), &c.signature, &bare, None), SigOutcome::Unsupported(_)));
}
#[test] fn md5_is_unsupported() { /* AlgorithmId { oid: md5WithRSAEncryption, params: Some(vec![5,0]) } with root.pem's key → Unsupported(starts_with("MD5")) */ }
#[test] fn csr_self_signature() { assert_eq!(Csr::from_der(&fixture("req.csr")).unwrap().verify_self_signature(), SigOutcome::Valid); }
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**, and **Step 5: Commit** `feat(pki): verify RSA, PSS, ECDSA, Ed25519 and DSA signatures`

---

### Task 7: Certificate sources, trust anchors and path building

**Files:**
- Create: `crates/pki-core/src/store.rs`, `src/trust.rs`, `src/build.rs`

**Interfaces:**
- Consumes: `Certificate`, `Name::matches`, `subject_key_id`/`authority_key_id`, `source::extract_input` (Tasks 2–5).
- Produces (`store.rs`):
  - `pub trait CertSource: Send + Sync { fn label(&self) -> &str; fn issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>>; }`: every certificate whose subject `matches` the cert's issuer. This is the M3 seam: the workspace becomes one more `CertSource`.
  - `pub struct CertPool` with `new(label: impl Into<String>, certs: Vec<Arc<Certificate>>) -> Self`, `certs(&self) -> &[Arc<Certificate>]` and `push(&mut self, Arc<Certificate>)`. It deduplicates by SHA-256 and implements `CertSource`.
  - `pub struct TrustAnchors` with `new(label: impl Into<String>, certs: Vec<Arc<Certificate>>) -> Self`, `label(&self) -> &str`, `certs(&self) -> &[Arc<Certificate>]`, `contains(&self, cert: &Certificate) -> bool` (by SHA-256), `issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>>` and `merge(self, other: TrustAnchors, label: String) -> TrustAnchors`.
- Produces (`trust.rs`):
  - `pub trait RootsProvider: Send + Sync { fn load(&self) -> Result<Vec<Arc<Certificate>>, String>; }`
  - `pub struct OsRoots;` uses `rustls_native_certs::load_native_certs()` and parses each DER with `Certificate::from_der`, skipping the ones that fail. It returns `Err("Couldn't read the OS trust store: {first error}.")` only when nothing loaded and there were errors.
  - `pub struct FixedRoots(pub Vec<Arc<Certificate>>);`, used by tests and the app's test constructor.
  - `pub fn anchors_from_bytes(raw: &[u8]) -> Result<Vec<Arc<Certificate>>, String>`. Every certificate in the file is an anchor. It returns `Err("This file has no certificates.")` when there are none, and the input error's text when decoding fails.
- Produces (`build.rs`):
  - `pub struct BuildOptions { pub max_depth: usize, pub max_paths: usize, pub max_steps: usize }` with `Default` = `10, 64, 10_000`.
  - `#[derive(Clone)] pub struct CandidatePath { pub certs: Vec<Arc<Certificate>>, pub sources: Vec<String>, pub anchor: Option<Arc<Certificate>> }`. `certs` runs from the leaf (target) towards the anchor and excludes the anchor. `sources[i]` is the label `certs[i]` came from; the target's is `"target"`.
  - `pub fn build_paths(target: &Arc<Certificate>, anchors: &TrustAnchors, sources: &[&dyn CertSource], opts: &BuildOptions) -> Vec<CandidatePath>`

**Path building:**
1. If the target is an anchor (`contains`), return `[CandidatePath { certs: vec![], sources: vec![], anchor: Some(that anchor) }]` and nothing else.
2. Otherwise run a depth-first search from `[target]`. At a path whose last certificate is `c`:
   - **Anchor candidates:** `anchors.issuers_of(c)`, excluding `c` itself. Each one completes a path, which is recorded in discovery order.
   - **Intermediate candidates:** `issuers_of(c)` from each source in order. Skip any that is already in the path (by SHA-256), that is an anchor, or that is `c` itself; deduplicate across sources (the first source wins the label).
   - **Order** both lists by: authority key id of `c` equal to the candidate's subject key id first; then candidates whose validity contains `now = Utc::now()`; then discovery order. The sort is stable.
   - Recurse into each intermediate while `path.len() < max_depth`.
3. Stop when `max_paths` complete paths are found or `max_steps` candidate visits have been spent.
4. If no complete path was found, return exactly one partial path (`anchor: None`): the longest path explored, with the first one found winning ties.

- [ ] **Step 1: Write failing tests**

```rust
fn c(f: &str) -> Arc<Certificate> { Arc::new(Certificate::from_der(&fixture(f)).unwrap()) }
#[test] fn builds_leaf_int_root() {
    let anchors = TrustAnchors::new("test", vec![c("root.pem")]);
    let pool = CertPool::new("bundle.pem", vec![c("int.pem")]);
    let paths = build_paths(&c("leaf.pem"), &anchors, &[&pool], &BuildOptions::default());
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].certs.iter().map(|x| x.display_name()).collect::<Vec<_>>(), ["api.example.test", "Rusty Test Issuing CA"]);
    assert_eq!(paths[0].sources, ["target", "bundle.pem"]);
    assert_eq!(paths[0].anchor.as_ref().unwrap().display_name(), "Rusty Test Root CA");
}
#[test] fn builds_path_from_shuffled_pool_with_duplicates() {
    let pool = CertPool::new("bundle", vec![c("root.pem"), c("leaf.pem"), c("int.pem"), c("leaf.pem"), c("leaf2.pem")]);
    let anchors = TrustAnchors::new("t", vec![c("root.pem")]);
    let paths = build_paths(&c("leaf.pem"), &anchors, &[&pool], &BuildOptions::default());
    assert_eq!(paths[0].certs.len(), 2);
}
#[test] fn unanchored_returns_longest_partial() {
    let pool = CertPool::new("bundle", vec![c("int.pem"), c("root.pem")]);
    let paths = build_paths(&c("leaf.pem"), &TrustAnchors::new("none", vec![]), &[&pool], &BuildOptions::default());
    assert_eq!(paths.len(), 1); assert!(paths[0].anchor.is_none()); assert_eq!(paths[0].certs.len(), 3);
}
#[test] fn target_that_is_an_anchor() {
    let paths = build_paths(&c("root.pem"), &TrustAnchors::new("t", vec![c("root.pem")]), &[], &BuildOptions::default());
    assert!(paths[0].certs.is_empty() && paths[0].anchor.is_some());
}
#[test] fn builder_terminates_on_name_loops() {
    // Every fixture certificate, twice over, as the pool; target leaf2.pem; no anchors.
    let start = std::time::Instant::now();
    let mut certs: Vec<_> = std::fs::read_dir(fixture_dir()).unwrap().filter_map(|e| { let p = e.unwrap().path();
        (p.extension()? == "pem").then(|| Certificate::from_der(&asn1_core::input::decode_input(&std::fs::read(&p).ok()?).ok()?.bytes).ok().map(Arc::new)).flatten() }).collect();
    certs.extend(certs.clone());
    let pool = CertPool::new("all", certs);
    let _ = build_paths(&c("leaf2.pem"), &TrustAnchors::new("none", vec![]), &[&pool], &BuildOptions::default());
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}
#[test] fn anchors_from_bytes_reads_every_cert() {
    assert_eq!(anchors_from_bytes(&std::fs::read(fixture_path("bundle.pem")).unwrap()).unwrap().len(), 4);
    assert_eq!(anchors_from_bytes(&std::fs::read(fixture_path("req.csr")).unwrap()).unwrap_err(), "This file has no certificates.");
}
```

`builder_terminates_on_name_loops` must also exercise a real same-name loop. Add a unit test inside `build.rs` that builds 30 `Arc<Certificate>` clones of `int2.pem` mutated in memory: the `subject`/`issuer` fields are set to the same `Name` and `der` gets a distinct trailing tag so the fingerprints differ. The test asserts that `build_paths` returns within 1 s and that `paths.len() <= 64`.

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**, and **Step 5: Commit** `feat(pki): certificate sources, trust anchors and bounded path building`

---

### Task 8: Path validation core and report

**Files:**
- Create: `crates/pki-core/src/validate/mod.rs`, `src/validate/path.rs`, `src/report.rs`

**Interfaces:**
- Consumes: everything from Tasks 2–7.
- Produces (`validate/mod.rs`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Purpose { TlsServer, TlsClient, CodeSigning, Email, Any }
// label(): "TLS server", "TLS client", "Code signing", "Email", "Any purpose"; id()/from_id(): "tls-server", "tls-client", "code-signing", "email", "any"
// ALL: [Purpose; 5]
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum RevocationMode { Off, BestEffort, Require }
#[derive(Debug, Clone, Default)] pub struct PolicyInput { pub initial_policy_set: Option<Vec<ObjectIdentifier>>, pub initial_explicit_policy: bool } // None = any-policy
#[derive(Debug, Clone)] pub struct OcspEvidence { pub url: String, pub cert_sha256: [u8; 32], pub outcome: Result<crate::ocsp::OcspStatus, String> } // filled by Task 12; ocsp.rs declares OcspStatus now as an empty-shell enum { Good, Revoked { time: DateTime<Utc>, reason: Option<RevocationReason> }, Unknown }
pub struct ValidationInput<'a> {
    pub target: Arc<Certificate>, pub anchors: &'a TrustAnchors, pub sources: Vec<&'a dyn CertSource>,
    pub crls: Vec<Arc<Crl>>, pub ocsp: Vec<OcspEvidence>, pub time: DateTime<Utc>, pub purpose: Purpose,
    pub hostname: Option<String>, pub revocation: RevocationMode, pub policy: PolicyInput,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Status { Pass, Fail, Unsupported, NotChecked }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum CheckKind { Issuer, Validity, Signature, BasicConstraints, PathLength, KeyUsage, ExtendedKeyUsage, Hostname, NameConstraints, Policies, CriticalExtensions, Revocation, TrustAnchor }
// CheckKind::label(): "Issuer", "Validity", "Signature", "Basic constraints", "Path length", "Key usage", "Extended key usage", "Hostname", "Name constraints", "Policies", "Critical extensions", "Revocation", "Trust anchor"
#[derive(Debug, Clone)] pub struct Check { pub kind: CheckKind, pub status: Status, pub explanation: String }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum LinkStatus { SignatureVerified, SignatureInvalid, SignatureUnsupported, IssuerNotFound }
// label(): "Signature verified", "Signature doesn't verify", "Signature can't be checked", "Issuer not found"; icon(): "chain", "chain-broken", "chain-broken", "chain-broken"
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum CertBadge { Trusted, Valid, Expired, NotYetValid, Revoked, Invalid, Unsupported, Untrusted }
// icon(): "trusted", "valid", "expired", "not-yet-valid", "revoked", "invalid", "unsupported", "untrusted"; label(): "Trusted", "Valid", "Expired", "Not yet valid", "Revoked", "Invalid", "Can't be checked", "Untrusted"
#[derive(Debug, Clone)] pub struct CertReport { pub cert: Arc<Certificate>, pub source: String, pub is_anchor: bool, pub checks: Vec<Check>, pub link: Option<LinkStatus> }
// badge(): anchor with no Fail → Trusted; Revocation Fail → Revoked; Validity Fail (expired / not yet valid) → Expired / NotYetValid; TrustAnchor Fail → Untrusted; any Fail → Invalid; any Unsupported → Unsupported; else Valid
// has_problem(verdict): Fail present, or (verdict == Unsupported and Unsupported present)
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Verdict { Valid, Invalid, Unsupported }
#[derive(Debug, Clone)] pub struct ValidationResult { pub verdict: Verdict, pub certs: Vec<CertReport>, pub anchored: bool, pub time: DateTime<Utc>, pub purpose: Purpose, pub hostname: Option<String>, pub anchors_label: String }
// heading(): "Valid" | "Validation failed" | "Can't be fully checked"
// body(): Valid → "All {n} certificates passed every check." + " Revocation wasn't checked for {k} of them." when k > 0
//         Invalid → "{k} of {n} certificates has a problem." (have when k ≠ 1); Unsupported → "{k} of {n} certificates uses something Rusty ASN.1 can't check." (use when k ≠ 1)
pub fn validate(input: &ValidationInput) -> ValidationResult;
pub fn validate_path(path: &CandidatePath, input: &ValidationInput) -> ValidationResult;
```

- Produces (`report.rs`): `pub fn to_text(result: &ValidationResult) -> String`.

**`validate`:** call `build_paths(target, anchors, sources, default)` and then `validate_path` on each path. Return the first result whose verdict is `Valid`. Otherwise return the first `Unsupported` result. Otherwise return, in order of preference: the first anchored result whose `Signature` checks are all `Pass`; the first anchored result; the partial-path result. `verdict` is `Invalid` if any check is `Fail`, otherwise `Unsupported` if any check is `Unsupported`, otherwise `Valid`. `NotChecked` never changes the verdict.

**`validate_path`: the RFC 5280 §6.1 state machine, in prose.** Let `P[1..n]` be `path.certs` reversed (so `P[1]` was issued by the anchor and `P[n]` is the target). Let `A` be the anchor. The results are listed leaf first, then the intermediates, then the anchor.

*Initialisation:*
- `working_key = A.spki`, `working_dsa = dsa_params(&A.spki)`, `working_issuer = A.subject`
- `max_path_length = n`, `path_len_origin = None`
- name-constraint state and policy state come from Task 9; until then they are no-ops
- `policy_unsupported = false`

The anchor's `CertReport` (`is_anchor = true`, `source = anchors_label`) gets two checks:
- **Validity** against `time` (this is stricter than RFC 5280, like OpenSSL).
- **TrustAnchor** `Pass`, with `{name} is one of your trust anchors ({anchors_label}).`

The anchor's KU and BC are not checked.

*For each `i` in `1..=n`, with `c = P[i]`:*
1. **Signature:**
   - If `c.tbs_signature_alg != c.signature_alg` (compared as bytes) → `Fail` `The signature algorithm inside the certificate doesn't match the outer one.`
   - Otherwise `sig::verify(&c.signature_alg, c.tbs(), &c.signature, &working_key, working_dsa.as_ref())`: Valid → `Pass` `Signed by {issuer display name} ({algorithm name}).`; Invalid → `Fail` `The signature doesn't match {issuer display name}'s public key.`; Unsupported(msg) → `Unsupported` msg.
   - Set the issuer's `link` from the outcome (`SignatureVerified`, `SignatureInvalid` or `SignatureUnsupported`).
2. **Validity:**
   - `time < not_before` → `Fail` `Not valid until {not_before} UTC.`
   - `time > not_after` → `Fail` `Expired on {not_after} UTC, {d} days ago.`, with `d = (time − not_after).num_days()`. Use `1 day ago` for 1 and `less than a day ago` for 0.
   - Otherwise `Pass` `Valid until {not_after:%Y-%m-%d}.`
3. **Issuer:** if `!c.issuer.matches(&working_issuer)` → `Fail` `Issued by {c.issuer.display()}, but the certificate above it is {working_issuer.display()}.` (shown only on failure).
4. **Revocation:** `revocation::check(...)` (Task 10). Until then `Off` gives `NotChecked` `Revocation checking is off.`.
5. **Name constraints and policies:** Task 9.
6. **Extensions:**
   - A known extension that fails its typed accessor → `Fail` (CriticalExtensions) `The {name} extension can't be read.`
   - policyMappings, policyConstraints or inhibitAnyPolicy present (critical or not) → `policy_unsupported = true` and a `Policies` `Unsupported` check: `Uses {Policy mappings|Policy constraints|Inhibit any policy}, which Rusty ASN.1 doesn't check.`
   - Any critical extension not in the processed set → `Fail` (CriticalExtensions) `Has a critical {name or dotted OID} extension that Rusty ASN.1 doesn't understand.`
   - The processed set is basicConstraints, keyUsage, extKeyUsage, subjectAltName, issuerAltName, nameConstraints, certificatePolicies, policyMappings, policyConstraints, inhibitAnyPolicy, cRLDistributionPoints, freshestCRL, authorityInfoAccess, subjectInfoAccess, SKI, AKI, privateKeyUsagePeriod and subjectDirectoryAttributes.

*If `i < n` (`c` is a CA):*
7. **BasicConstraints:**
   - Absent → `Fail` `{name} issues certificates but has no basic constraints extension saying it is a CA.`
   - `ca == false` → `Fail` `{name} issues certificates but its basic constraints say it isn't a CA.`
   - Otherwise `Pass`: `CA, pathLenConstraint {k}, and {no CA below it|{m} CAs below it}.` or `CA, no path length limit.`
8. **PathLength:**
   - If `c` is not self-issued: if `max_path_length == 0` → `Fail` on `c`. When `path_len_origin` is `(origin_name, 0)`, the text is `{origin_name} has pathLenConstraint 0 but issues another CA.`; otherwise `{origin_name} has pathLenConstraint {k}, but more than {k} CA certificates follow it.` Then `max_path_length = max_path_length.saturating_sub(1)`.
   - If `path_len` is `Some(k)` and `k < max_path_length`, set `max_path_length = k` and `path_len_origin = (c.display_name(), k)`.
9. **KeyUsage:** present without bit 5 → `Fail` `{name} isn't allowed to sign certificates: its key usage lacks certificate signing.`; otherwise no check is listed.
10. **ExtendedKeyUsage**, when `purpose != Any` and the EKU is present: if it lacks both the purpose OID and anyExtendedKeyUsage `2.5.29.37.0` → `Fail` `{name} limits the certificates below it to {labels}, which doesn't include {purpose}.`
11. **Update:**
    - `working_issuer = c.subject`, `working_key = c.spki`
    - if `c`'s key is DSA with parameters, `working_dsa = dsa_params`; if DSA without parameters, keep `working_dsa`; otherwise `None`

*If `i == n` (the target, RFC 6.1.5):*
12. **KeyUsage** (when present and `purpose != Any`): TLS server/client need digitalSignature, keyEncipherment or keyAgreement; Code signing needs digitalSignature; Email needs digitalSignature, nonRepudiation or keyEncipherment. `Pass` `{labels} is allowed.` / `Fail` `Key usage doesn't allow {purpose}: it has {labels}.`
13. **ExtendedKeyUsage** (`purpose != Any`), with purpose OIDs serverAuth `1.3.6.1.5.5.7.3.1`, clientAuth `.2`, codeSigning `.3`, emailProtection `.4`:
    - Absent → `Pass` `No extended key usage, so every purpose is allowed.`
    - Contains the purpose or anyEKU → `Pass` `{purpose} is allowed.`
    - Otherwise `Fail` `Extended key usage doesn't include {purpose}: it has {labels}.`
14. **Hostname** (`purpose == TlsServer`): `None` → `NotChecked` `No hostname was given.`; otherwise `names::hostname_check(&c, host)` (Task 9; in this task, implement exact case-insensitive SAN dNSName match and IP match only).

*Partial paths (`anchor: None`):*
- If the topmost certificate is self-issued: run step 1 with its own key. Its report gets `TrustAnchor` `Fail` `{name} is a self-signed root that isn't one of your trust anchors.` (badge Untrusted).
- Otherwise its report gets `Issuer` `Fail` `No issuer certificate was found for {issuer DN}. Add it to the file, open it, or fetch it online.` and `Signature` `NotChecked` `The issuer wasn't found, so the signature can't be checked.` Set `link = IssuerNotFound`.
- Then process the certificates below it with `working_key` = the topmost's key, exactly as above. `anchored = false`.

**Check order within a report** (the vector is sorted by this before returning): Issuer, Validity, Signature, BasicConstraints, PathLength, KeyUsage, ExtendedKeyUsage, Hostname, NameConstraints, Policies, CriticalExtensions, Revocation, TrustAnchor.

**Report text** (`to_text`):

```
Rusty ASN.1 validation report
Validated at: {time display}
Purpose: {purpose label}
Hostname: {host or "(none)"}
Trust anchors: {anchors_label}
Result: {heading}. {body}

[{i}] {display_name} ({Leaf|Intermediate CA|Trust anchor|Root})
    Subject: {subject display}
    Issuer: {issuer display}
    SHA-256: {colon hex}
    Source: {source}
    {STATUS:<12} {check label}: {explanation}
```

Here `STATUS` is `PASS`, `FAIL`, `UNSUPPORTED` or `NOT CHECKED`. There is a blank line between certificates and the text ends with `\n`.

- [ ] **Step 1: Write failing tests** (`crates/pki-core/src/validate/mod.rs` tests; helper `input(...)` builds a `ValidationInput` with anchors `[root.pem]`, pool `[int.pem]`, `time = 2026-06-01T00:00:00Z`, `RevocationMode::Off`)

```rust
#[test] fn good_chain_is_valid_for_tls_server() {
    let r = run("leaf.pem", Purpose::TlsServer, Some("api.example.test"), t("2026-06-01"));
    assert_eq!(r.verdict, Verdict::Valid);
    assert_eq!(r.certs.len(), 3); assert!(r.certs[2].is_anchor);
    assert_eq!(r.certs[0].link, Some(LinkStatus::SignatureVerified));
    assert_eq!(expl(&r, 0, CheckKind::ExtendedKeyUsage), "TLS server is allowed.");
    assert_eq!(expl(&r, 1, CheckKind::BasicConstraints), "CA, pathLenConstraint 0, and no CA below it.");
}
#[test] fn expired_and_not_yet_valid() {
    let r = run("leaf.pem", Purpose::Any, None, t("2045-03-01"));
    assert_eq!(r.verdict, Verdict::Invalid);
    assert_eq!(expl(&r, 0, CheckKind::Validity), "Expired on 2045-01-01 00:00:00 UTC, 59 days ago.");
    assert_eq!(r.certs[0].badge(), CertBadge::Expired);
    assert_eq!(expl(&run("leaf.pem", Purpose::Any, None, t("2024-06-01")), 0, CheckKind::Validity), "Not valid until 2025-01-01 00:00:00 UTC.");
}
#[test] fn pathlen_zero_violation_explained() {
    let r = run_with_pool("leaf2.pem", &["int.pem", "int2.pem"], Purpose::Any, t("2026-06-01"));
    assert_eq!(r.verdict, Verdict::Invalid);
    assert!(r.certs.iter().flat_map(|c| &c.checks).any(|k| k.explanation == "Rusty Test Issuing CA has pathLenConstraint 0 but issues another CA."));
}
#[test] fn wrong_purpose_and_unknown_critical() {
    assert_eq!(expl(&run("leaf.pem", Purpose::CodeSigning, None, t("2026-06-01")), 0, CheckKind::ExtendedKeyUsage),
               "Extended key usage doesn't include Code signing: it has TLS server, TLS client.");
    assert_eq!(expl(&run("leaf-critical-unknown.pem", Purpose::Any, None, t("2026-06-01")), 0, CheckKind::CriticalExtensions),
               "Has a critical 1.3.6.1.4.1.55555.2 extension that Rusty ASN.1 doesn't understand.");
}
#[test] fn policy_mapping_is_unsupported_never_valid() {
    let r = run_with_pool("leaf-policymap.pem", &["int-policymap.pem"], Purpose::Any, t("2026-06-01"));
    assert_eq!(r.verdict, Verdict::Unsupported);
    assert_eq!(r.heading(), "Can't be fully checked");
}
#[test] fn untrusted_root_and_missing_issuer() {
    let r = run_anchors("leaf.pem", &[], &["int.pem", "root.pem"]);
    assert_eq!(r.verdict, Verdict::Invalid); assert!(!r.anchored);
    assert_eq!(r.certs.last().unwrap().badge(), CertBadge::Untrusted);
    let r = run_anchors("leaf.pem", &["root.pem"], &[]);
    assert_eq!(r.certs.last().unwrap().link, Some(LinkStatus::IssuerNotFound));
}
#[test] fn tampered_signature_fails() {
    // anchors [sig-p256.pem]; target sig-p256-tampered.der (different fingerprint, same name, so the anchor is its issuer)
    // → path [tampered] anchored by sig-p256 → Signature Fail "The signature doesn't match sig p256's public key.", verdict Invalid
}
#[test] fn report_text_header() {
    let txt = crate::report::to_text(&run("leaf.pem", Purpose::TlsServer, Some("api.example.test"), t("2026-06-01")));
    assert!(txt.starts_with("Rusty ASN.1 validation report\nValidated at: 2026-06-01 00:00:00 UTC\nPurpose: TLS server\nHostname: api.example.test\n"));
    assert!(txt.contains("PASS         Signature: Signed by Rusty Test Issuing CA (ecdsa-with-SHA384).\n"));
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement the state machine exactly as written**, **Step 4: confirm they pass**.
- [ ] **Step 5: Commit** `feat(pki): RFC 5280 path validation with plain-language checks and text report`

---

### Task 9: Name constraints, hostname matching and certificate policies

**Files:**
- Create: `crates/pki-core/src/validate/names.rs`, `src/validate/policy.rs`; modify: `src/validate/path.rs`

**Interfaces:**
- Consumes: `Constraint`, `NameConstraints`, `GeneralName`, `Policy`, `PolicyInput`, `Check` (Tasks 4, 8).
- Produces (`names.rs`):
  - `pub fn dns_within(name: &str, constraint: &str) -> bool`, `pub fn email_within(addr: &str, constraint: &str) -> bool`, `pub fn uri_within(uri: &str, constraint: &str) -> Option<bool>` (`None` when the URI has no host), `pub fn ip_within(ip: &[u8], addr: &[u8], mask: &[u8]) -> bool`, `pub fn dn_within(name: &Name, base: &Name) -> bool`
  - `pub struct NameConstraintState { … }` with `new() -> Self`, `add(&mut self, ca_name: &str, nc: &NameConstraints)` and `check(&self, cert: &Certificate) -> Option<Check>` (`None` when nothing constrains this certificate).
  - `pub fn hostname_check(cert: &Certificate, host: &str) -> Check`
- Produces (`policy.rs`): `pub struct PolicyState { … }` with `new(input: &PolicyInput) -> Self`, `apply(&mut self, policies: Option<&[Policy]>)` (one call per certificate, `None` when the extension is absent), and `finish(&self) -> Option<Check>`.

**Name constraints (RFC 5280 §4.2.1.10, §6.1.3 b–c, §6.1.4 g):**
- **State.** For each form F ∈ {Dns, Email, Uri, Ip, Directory}, keep `permitted[F]: Vec<(ca_name, Vec<Constraint>)>`, one entry per CA whose extension had at least one permitted subtree of form F, and `excluded[F]: Vec<(ca_name, Constraint)>`.
- **Accumulating.** `add` appends a CA's subtrees after that CA has been processed, so they apply to the certificates below it.
  - `has_min_max` → every later check is `Unsupported`, with `{ca} uses minimum or maximum in its name constraints, which Rusty ASN.1 doesn't check.`
  - Each `Constraint::Other(form)` is recorded as `unsupported_forms`.
- **Which names are checked**, for certificate `c` (skip `c` when it is self-issued and not the target):
  - its subject DN, when non-empty (Directory);
  - every SAN entry;
  - when `c` has **no** SAN extension, each subject `emailAddress` (Email).
  - A SAN entry `Other(form)`, when any CA constrained that form → `Unsupported` `{ca} constrains {form} names, which Rusty ASN.1 can't check.`
- **The check.** For each name of form F:
  - **Permitted:** for every `(ca, list)` in `permitted[F]`, the name must be within at least one constraint in `list`; otherwise `Fail` `{name} is outside the names {ca} permits.` Requiring every CA's list in turn is the intersection, without computing it.
  - **Excluded:** if the name is within any `excluded[F]` constraint → `Fail` `{name} is in a subtree {ca} excludes.`
- **Matching:**
  - **Dns:** ASCII case-insensitive. An empty constraint matches everything. A constraint starting with `.` matches only names that end with it (subdomains). Otherwise the name equals the constraint or ends with `.` + constraint.
  - **Email:**
    - A constraint containing `@` must equal the whole address (local part case-sensitive, host case-insensitive).
    - A constraint starting with `.` matches addresses whose host ends with it.
    - Otherwise the address's host must equal the constraint, case-insensitively.
  - **Uri:**
    - Take the host: the authority after `scheme://`, minus any `userinfo@` and `:port`. Bracketed IPv6 counts as host text.
    - No host → `Fail` `{uri} has no host, so it can't satisfy {ca}'s name constraints.`
    - A constraint starting with `.` matches subdomain hosts. Otherwise the host equals the constraint, case-insensitively.
  - **Ip:** equal lengths (4 with a 4-byte mask, or 16 with a 16-byte mask), and `ip & mask == addr & mask` byte-wise. Different families never match.
  - **Directory:** `name.is_within(base)`.
- **Result.** If no constraint of the name's form is in force, no check is recorded. When constraints exist and all names pass → `Pass` `All names are within {ca list}'s name constraints.`

**Hostname (`hostname_check`, TLS server only):**
- If `host` parses as `std::net::IpAddr`, compare it with SAN iPAddress entries (`Pass` `{host} matches an IP address in the SAN.`).
- Otherwise lowercase it, strip one trailing `.`, and compare it with each SAN dNSName (lowercased):
  - equal → `Pass` `{host} matches a DNS name in the SAN.`;
  - a pattern `*.rest` matches when `host` has exactly one label more than `rest` and ends with `.rest`. The `*` must be the whole leftmost label, and patterns like `*.com` (`rest` without a `.`) never match.
- No SAN dNSName or iPAddress at all → `Fail` `The certificate has no DNS names or IP addresses in its subject alternative names, so {host} can't match. The common name isn't used for hostname checks.`
- Otherwise → `Fail` `{host} doesn't match any name in the SAN ({comma-separated names}).`

**Policies: RFC 5280 §6.1.3 d–f and §6.1.5 g, as a set model.** The valid_policy_tree reduces to a set because policy mapping is unsupported (policyMappings make the path Unsupported before this runs), and the inhibitAnyPolicy extension and initial-inhibit-any-policy are not offered, so `inhibit_anyPolicy > 0` always holds.
- **State:** `set: Option<BTreeSet<Oid>>`, starting as `Some({anyPolicy})`. `None` means the tree is NULL.
- **`apply(policies)`:**
  - extension absent → `set = None`;
  - `set == None` → stays `None`;
  - otherwise let `P` = the asserted OIDs and `S` = the current set. The new set `S'` contains:
    - every `p ∈ P \ {anyPolicy}` with `p ∈ S` or `anyPolicy ∈ S`;
    - when `anyPolicy ∈ P`, every `q ∈ S` (including `anyPolicy` itself).
  - An empty `S'` becomes `None`.
- **`finish()`:**
  - Let `I = initial_policy_set` (`None` = any).
  - `authorities` = the final `set`.
  - `user` =
    - `authorities` when `I` is any;
    - otherwise `(authorities \ {any}) ∩ I`, plus all of `I` when `anyPolicy ∈ authorities`.
  - If `initial_explicit_policy` and (`authorities` is `None` or `user` is empty) → `Fail` `No certificate policy is accepted by the whole path.`
  - If `initial_explicit_policy` and `user` is non-empty → `Pass` `Valid for policies: {dotted list, anyPolicy shown as "any policy"}.`
  - Without explicit policy, record no check (the app's default).
- **Wiring.** `path.rs` calls `apply` for every `P[i]` while `!policy_unsupported`, and calls `finish` on the target only when `!policy_unsupported`. The Policies check goes on the target's report.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn dns_rules() {
    assert!(dns_within("api.example.test", "example.test") && dns_within("example.test", "example.test"));
    assert!(!dns_within("badexample.test", "example.test"));
    assert!(dns_within("a.example.test", ".example.test") && !dns_within("example.test", ".example.test"));
    assert!(dns_within("anything", ""));
}
#[test] fn email_uri_ip_rules() {
    assert!(email_within("ops@example.test", "example.test") && !email_within("ops@sub.example.test", "example.test"));
    assert!(email_within("ops@sub.example.test", ".example.test") && email_within("ops@Example.Test", "ops@example.test"));
    assert_eq!(uri_within("http://user@host.example.test:8080/x", ".example.test"), Some(true));
    assert_eq!(uri_within("urn:isbn:123", "example.test"), None);
    assert!(ip_within(&[192, 0, 2, 5], &[192, 0, 2, 0], &[255, 255, 255, 0]) && !ip_within(&[192, 0, 3, 5], &[192, 0, 2, 0], &[255, 255, 255, 0]));
    assert!(!ip_within(&[0; 16], &[192, 0, 2, 0], &[255, 255, 255, 0]));
}
#[test] fn constrained_ca_fixtures() {
    assert_eq!(run_with_pool("leaf-nc-ok.pem", &["int-nc.pem"], Purpose::Any, t("2026-06-01")).verdict, Verdict::Valid);
    let bad = run_with_pool("leaf-nc-excluded.pem", &["int-nc.pem"], Purpose::Any, t("2026-06-01"));
    assert_eq!(expl(&bad, 0, CheckKind::NameConstraints), "bad.example.test is in a subtree Rusty Constrained CA excludes.");
    let out = run_with_pool("leaf-nc-outside.pem", &["int-nc.pem"], Purpose::Any, t("2026-06-01"));
    assert_eq!(expl(&out, 0, CheckKind::NameConstraints), "api.example.org is outside the names Rusty Constrained CA permits.");
}
#[test] fn hostname_wildcards() {
    let leaf = cert("leaf.pem");
    for (h, ok) in [("api.example.test", true), ("API.example.test.", true), ("x.apps.example.test", true),
                    ("a.b.apps.example.test", false), ("apps.example.test", false), ("192.0.2.10", true), ("foo.example.test", false)] {
        assert_eq!(hostname_check(&leaf, h).status == Status::Pass, ok, "{h}");
    }
}
#[test] fn policy_set_model() {
    let (p1, p2) = (oid("2.16.840.1.101.3.2.1.48.1"), oid("2.16.840.1.101.3.2.1.48.2"));
    let mut s = PolicyState::new(&PolicyInput { initial_policy_set: Some(vec![p2.clone()]), initial_explicit_policy: true });
    s.apply(Some(&[pol(&p1)])); s.apply(Some(&[pol(&ANY_POLICY)]));
    assert_eq!(s.finish().unwrap().status, Status::Fail);
    let mut s = PolicyState::new(&PolicyInput { initial_policy_set: None, initial_explicit_policy: true });
    s.apply(Some(&[pol(&p1)])); s.apply(None);
    assert_eq!(s.finish().unwrap().explanation, "No certificate policy is accepted by the whole path.");
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement and wire into `path.rs`**, **Step 4: confirm the tests pass (including Task 8's)**.
- [ ] **Step 5: Commit** `feat(pki): name constraints, hostname matching and certificate policies`

---

### Task 10: Revocation with CRLs

**Files:**
- Create: `crates/pki-core/src/validate/revocation.rs`; modify: `src/validate/path.rs`

**Interfaces:**
- Consumes: `Crl` (`find`, `is_delta`, `issuing_distribution_point`, `Idp`), `Certificate::{crl_distribution_points, issuer_alt_names, basic_constraints}`, `GeneralName`, `sig::verify`, `ValidationInput`, `OcspEvidence`, `validate_path`, `build_paths` (Tasks 3–9).
- Produces: `pub(crate) fn check(cert: &Certificate, issuer_key: &Spki, issuer_cert: Option<&Certificate>, issuer_dsa: Option<&DsaParams>, input: &ValidationInput, anchor: &Arc<Certificate>, depth: u8) -> Check`. `issuer_cert` is `None` when the issuer is the anchor and the anchor has no certificate fields beyond its key.
- Produces: `#[derive(Debug, PartialEq, Eq)] pub(crate) enum Scope { Covers, DoesNotCover, Unsupported(&'static str) }` `pub(crate) fn crl_scope(crl: &Crl, cert: &Certificate) -> Scope` (steps 1–3 below, then computes the certificate's distribution-point names and calls `idp_scope`), and `pub(crate) fn idp_scope(idp: &Idp, dp_names: &[GeneralName], is_ca: bool) -> Scope` (steps 4–10). Both are unit-tested on their own.

**Rules (full CRLs only, fail closed).** For a non-anchor certificate `c` issued by the CA whose name is `N = c.issuer`:
1. `input.revocation == Off` → `NotChecked` `Revocation checking is off.`
2. **OCSP evidence** for `c` (matched by SHA-256):
   - `Revoked` → `Fail` `Revoked on {time} UTC ({reason label}), according to the OCSP responder at {url}.`;
   - `Good` → `Pass` `Not revoked according to the OCSP responder at {url}.`;
   - `Unknown`/`Err` is remembered as a note and the CRL steps continue.
3. **Unsupported features on `c`:**
   - `c` has a freshestCRL extension → `Unsupported` `This certificate points to delta CRLs, which Rusty ASN.1 can't check.`
   - `c`'s CRL distribution points have `has_crl_issuer` → `Unsupported` `This certificate's CRLs come from another issuer (indirect CRL), which Rusty ASN.1 can't check.`
   - `c`'s CRL distribution points have `has_reasons` → `Unsupported` `This certificate's CRLs are split by reason, which Rusty ASN.1 can't check.`
   - `c`'s CRL distribution points have `relative_name` → `Unsupported` `This certificate names its CRL relative to the CRL issuer, which Rusty ASN.1 can't check.`
   - These are skipped when step 2 passed.
4. **Candidates** are the CRLs in `input.crls` whose `issuer.matches(N)` and whose `crl_scope(crl, c)` is not `DoesNotCover`. A `Scope::Unsupported(reason)` candidate is unsupported with that reason.

   **Scope (`crl_scope`, RFC 5280 §6.3.3 (b) for complete CRLs).** Apply these in order; the first that applies decides:
   1. `is_delta` → `Unsupported("is a delta CRL")`.
   2. Any entry has a certificateIssuer extension, or the IDP has `indirect` → `Unsupported("is an indirect CRL")`.
   3. No IDP → `Covers`.
   4. The IDP has `relative_name` → `Unsupported("names its distribution point relative to the CRL issuer")`.
   5. The IDP has `full_names` → it covers `c` only if at least one of its names equals at least one name in **`c`'s distribution-point names**, which are:
      - the fullName names of every distribution point in `c`'s CRLDP extension (step 3 already turned cRLIssuer, reasons and relative names into Unsupported); plus
      - `c`'s issuer as a directory name, plus every name in `c`'s issuerAltName extension. RFC 5280 §6.3.2 has CRLs issued by the certificate issuer but not named in a distribution point processed against a DP whose fullName is the certificate issuer's name and issuerAltName. This also covers a certificate that has no CRLDP extension at all.

      Two names are equal when both are directory names and `Name::matches`, or both are the same other form (URI, DNS, email, IP) with byte-identical values. URIs are **not** case-folded: a false match would accept a CRL that doesn't cover the certificate. No match → `DoesNotCover`.
   6. `only_user` and `c` has basic constraints with `ca == true` → `DoesNotCover` (RFC (b)(2)(ii)).
   7. `only_ca` and `c` doesn't have basic constraints with `ca == true` → `DoesNotCover` (RFC (b)(2)(iii)).
   8. `only_attribute` → `Unsupported("is limited to attribute certificates")`.
   9. `only_some_reasons` → `Unsupported("covers only some revocation reasons")`.
   10. Otherwise → `Covers`.

   An IDP that can't be decoded makes the CRL unusable: `its issuing distribution point extension can't be read`.

   Each candidate with `Covers` is then checked for usability:
   - an unknown critical CRL extension → unusable `it has a critical {name} extension Rusty ASN.1 doesn't understand`. CRL extensions that are understood: AKI, CRL number, issuerAltName, IDP, delta indicator and freshestCRL;
   - an unknown critical entry extension → unusable `an entry has a critical extension Rusty ASN.1 doesn't understand`. Entry extensions that are understood: reason, invalidity date, certificateIssuer and hold instruction;
   - `next_update` present and `time > next_update` → unusable `it expired on {next_update} UTC`;
   - `tbs_signature_alg != signature_alg` → unusable `its signature algorithm fields don't match`;
   - **signer:**
     - **(a)** the issuer's key (`issuer_key`, `issuer_dsa`) verifies the CRL, and the issuer's KU, if present, has cRLSign (bit 6). If the key verifies but cRLSign is missing → unusable `{issuer} isn't allowed to sign CRLs`.
     - **(b)** otherwise, only when `depth == 0`: any certificate from `input.sources` whose subject `matches(N)` and whose KU (if present) has cRLSign, whose key verifies the CRL, and which itself validates. Validation means `build_paths` with anchors = `[anchor]` only, then `validate_path` with the same time, `Purpose::Any`, the same revocation mode and CRLs, and `depth + 1` (so its own CRLs are checked with rule (a) only), giving `Verdict::Valid`.
     - Neither → unusable `its signature doesn't verify with {issuer}'s key or any CRL signing certificate that chains to the same trust anchor`.
5. **Deciding:**
   - Some usable candidate has an entry for `c.serial` (byte-equal) whose `revocation_date <= time` → `Fail` `Revoked on {revocation_date} UTC ({reason label or "no reason given"}).`. An entry dated after `time` means the certificate is not revoked at `time`.
   - Otherwise some candidate is unsupported → `Unsupported` `The CRL from {N display} {reason}, which Rusty ASN.1 can't check.`
   - Otherwise some candidate is usable → `Pass` `Not revoked according to the CRL from {issuer display name} issued {this_update:%Y-%m-%d}.`
   - Otherwise some candidates exist (all unusable) → `Fail` `The CRL from {issuer display name} can't be used: {reasons joined by "; "}.`
   - Otherwise (no candidate): `Require` → `Fail` `No CRL from {issuer display name} was found.`; `BestEffort` → `NotChecked` `Not checked: no CRL from {issuer display name} was found.` When CRLs from that issuer exist but every one is `DoesNotCover`, the text instead reads `No CRL from {issuer display name} covers this certificate.` / `Not checked: no CRL from {issuer display name} covers this certificate.` If step 2 left an OCSP note, append ` The OCSP responder couldn't confirm it either: {note}.`

- [ ] **Step 1: Write failing tests**

```rust
fn rev(target: &str, crls: &[&str], mode: RevocationMode, time: &str) -> ValidationResult { /* anchors [root], pool [int], crls parsed from fixtures */ }
#[test] fn revoked_leaf_fails_with_reason() {
    let r = rev("leaf-revoked.pem", &["int.crl", "root.crl"], RevocationMode::Require, "2026-06-01");
    assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
    assert_eq!(expl(&r, 0, CheckKind::Revocation), "Revoked on 2025-06-01 00:00:00 UTC (key compromise).");
    assert_eq!(rev("leaf-revoked.pem", &["int.crl", "root.crl"], RevocationMode::Require, "2025-05-01").certs[0].badge(), CertBadge::Valid);
}
#[test] fn good_leaf_passes_and_modes() {
    let r = rev("leaf.pem", &["int.crl", "root.crl"], RevocationMode::Require, "2026-06-01");
    assert_eq!(r.verdict, Verdict::Valid);
    assert_eq!(expl(&r, 0, CheckKind::Revocation), "Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01.");
    let none = rev("leaf.pem", &[], RevocationMode::BestEffort, "2026-06-01");
    assert_eq!(none.verdict, Verdict::Valid); assert_eq!(status(&none, 0, CheckKind::Revocation), Status::NotChecked);
    assert_eq!(rev("leaf.pem", &[], RevocationMode::Require, "2026-06-01").verdict, Verdict::Invalid);
}
#[test] fn stale_crl_is_unusable() {
    let stale = rev("leaf.pem", &["int-stale.crl", "root.crl"], RevocationMode::BestEffort, "2026-06-01");
    assert_eq!(expl(&stale, 0, CheckKind::Revocation), "The CRL from Rusty Test Issuing CA can't be used: it expired on 2026-01-01 00:00:00 UTC.");
}
#[test] fn idp_matching_uri_covers_the_cert() {
    assert_eq!(crl_scope(&crl("int-idp.crl"), &cert("leaf.pem")), Scope::Covers);
    let ok = rev("leaf.pem", &["int-idp.crl", "root.crl"], RevocationMode::Require, "2026-06-01");
    assert_eq!(ok.verdict, Verdict::Valid);
    let revoked = rev("leaf-revoked.pem", &["int-idp.crl", "root.crl"], RevocationMode::Require, "2026-06-01");
    assert_eq!(expl(&revoked, 0, CheckKind::Revocation), "Revoked on 2025-06-01 00:00:00 UTC (key compromise).");
    // root.crl has no IDP, so it covers the intermediate whatever the intermediate's CRLDP says
    assert_eq!(status(&ok, 1, CheckKind::Revocation), Status::Pass);
}
#[test] fn idp_with_other_uri_does_not_cover() {
    assert_eq!(crl_scope(&crl("int-idp-other.crl"), &cert("leaf.pem")), Scope::DoesNotCover);
    let be = rev("leaf.pem", &["int-idp-other.crl", "root.crl"], RevocationMode::BestEffort, "2026-06-01");
    assert_eq!(status(&be, 0, CheckKind::Revocation), Status::NotChecked);
    assert_eq!(expl(&be, 0, CheckKind::Revocation), "Not checked: no CRL from Rusty Test Issuing CA covers this certificate.");
    let req = rev("leaf.pem", &["int-idp-other.crl", "root.crl"], RevocationMode::Require, "2026-06-01");
    assert_eq!(req.verdict, Verdict::Invalid);
    assert_eq!(expl(&req, 0, CheckKind::Revocation), "No CRL from Rusty Test Issuing CA covers this certificate.");
}
#[test] fn only_ca_certs_crl_excludes_leaf() {
    assert_eq!(crl_scope(&crl("int-idp-ca-only.crl"), &cert("leaf.pem")), Scope::DoesNotCover);
    assert_eq!(crl_scope(&crl("int-idp-ca-only.crl"), &cert("int2.pem")), Scope::Covers);
    assert_eq!(rev("leaf.pem", &["int-idp-ca-only.crl", "root.crl"], RevocationMode::Require, "2026-06-01").verdict, Verdict::Invalid);
}
#[test] fn only_some_reasons_is_unsupported() {
    assert_eq!(crl_scope(&crl("int-idp-reasons.crl"), &cert("leaf.pem")), Scope::Unsupported("covers only some revocation reasons"));
    let r = rev("leaf.pem", &["int-idp-reasons.crl", "root.crl"], RevocationMode::BestEffort, "2026-06-01");
    assert_eq!(r.verdict, Verdict::Unsupported);
    assert_eq!(expl(&r, 0, CheckKind::Revocation),
               "The CRL from CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US covers only some revocation reasons, which Rusty ASN.1 can't check.");
}
#[test] fn digicert_crl_scope_is_supported() {
    // No DigiCert certificate is bundled, so test the IDP half directly.
    let idp = Crl::from_der(&sample("X509_CRL.crl")).unwrap().issuing_distribution_point().unwrap().unwrap();
    let url = "http://crl3.digicert.com/DigiCertG5TLSRSA4096SHA3842021CA1-1.crl";
    assert_eq!(idp_scope(&idp, &[GeneralName::Uri(url.into())], false), Scope::Covers);
    assert_eq!(idp_scope(&idp, &[GeneralName::Uri(url.to_uppercase())], false), Scope::DoesNotCover);
}
#[test] fn crl_index_lookup_is_fast() {
    let crl = Crl::from_der(&sample("X509_CRL.crl")).unwrap();
    let start = std::time::Instant::now();
    for i in 0u32..10_000 { let _ = crl.find(&i.to_be_bytes()); }
    for e in crl.entries.iter().take(1000) { assert!(crl.find(&e.serial).is_some()); }
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement and wire into `path.rs` step 4**, **Step 4: confirm they pass**.
- [ ] **Step 5: Commit** `feat(pki): CRL revocation checks, fail-closed, with separate CRL signers`

---

### Task 11: NIST PKITS: vendor the data and run every case

**Files:**
- Create: `crates/pki-core/tests/data/pkits/certs/*.crt` (405), `crates/pki-core/tests/data/pkits/crls/*.crl` (173), `crates/pki-core/tests/data/pkits/README.md`, `crates/pki-core/tests/data/pkits/cases.tsv` (verbatim from Appendix A), `crates/pki-core/tests/pkits.rs`

**Interfaces:**
- Consumes: `Certificate`, `Crl`, `TrustAnchors`, `CertPool`, `validate`, `PolicyInput`, `RevocationMode::Require` (Tasks 3–10).

**Data provenance** (verified on 2026-12-19):
- Archive: `https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip`, 3,052,513 bytes, SHA-256 `592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665`.
- Test descriptions (not vendored): `https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS.pdf`, SHA-256 `506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea`.
- Licence: a work of the US federal government (NIST), so it is in the public domain in the United States (17 U.S.C. §105).

**`cases.tsv` format:** one row per case variant, tab-separated: `id`, `settings`, `expect` and `files`.
- `files` is space-separated and never lists `TrustAnchorRootCertificate.crt` or `TrustAnchorRootCRL.crl`, which every case uses.
- `settings` is either `-` (PKITS default: any-policy, explicit off) or a comma list of `explicit` and `p1`/`p2`/`p1+p2`. The p-values are `initial-policy-set` = NIST-test-policy-1 `2.16.840.1.101.3.2.1.48.1` and/or NIST-test-policy-2 `…48.2`.
- `expect` is one of:
  - `pass` → `Verdict::Valid`
  - `fail` → `Verdict::Invalid`
  - `unsupported` → exactly `Verdict::Unsupported`: PKITS says valid, but the path uses something the spec lists as unsupported
  - `not_valid` → `Invalid` or `Unsupported`: PKITS says invalid, or the result depends on unsupported policy processing
- The mapping was produced mechanically from the PKITS descriptions. A case uses something unsupported when either of these holds:
  - a non-anchor certificate in it carries policyMappings, policyConstraints, inhibitAnyPolicy or freshestCRL, or a CRLDP with cRLIssuer, reasons or a relative name;
  - a CRL from that certificate's issuer has a `Scope::Unsupported` scope for that certificate under Task 10's `crl_scope` rules. That means delta, indirect (IDP flag or certificateIssuer entries), IDP relative name, onlyContainsAttributeCerts or onlySomeReasons. A CRL whose IDP scope excludes the certificate doesn't count.
- Under the controller's IDP ruling, 4.5.3–4.5.8, 4.14.1–4.14.3 and 4.14.11–4.14.13 are ordinary `pass`/`fail` rows. 4.14.3, 4.14.11 and 4.14.12 fail because no CRL covers the end entity.
- Every `pass`/`fail` row was cross-checked with `openssl verify -attime 1590969600 -crl_check_all -policy_check`. There were four disagreements, all OpenSSL limitations on things RFC 5280 requires:
  - 4.1.5: DSA parameter inheritance.
  - 4.4.19, 4.5.4 and 4.5.6: a CRL signed by a different key of the same CA. OpenSSL reports "different CRL scope" or "unable to get certificate CRL"; RFC 5280 §6.3.3 (f) allows it, and Task 10 rule (b) handles it.
- Counts: 241 rows: 69 pass, 79 fail, 35 unsupported, 58 not_valid.

**Harness (`#[test] fn pkits_all_cases()`):** for each row:
- `target` = the last `.crt` in `files`;
- pool = the other `.crt` files (`CertPool::new("PKITS", …)`);
- crls = `TrustAnchorRootCRL.crl` + every `.crl` in `files`;
- anchors = `TrustAnchors::new("PKITS trust anchor", [TrustAnchorRootCertificate.crt])`;
- `time = 2020-06-01T00:00:00Z`, `Purpose::Any`, `hostname: None`, `RevocationMode::Require`, and `policy` from `settings`.

Compare each row's result with `expect`, collect **every** mismatch as `{id} [{settings}] expected {expect}, got {verdict:?}: {first Fail/Unsupported explanation}`, and assert the list is empty. Also assert that 241 rows ran.

- [ ] **Step 1: Download, verify and vendor**

```bash
S=$(mktemp -d) && curl -sSfL -o "$S/PKITS_data.zip" https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip
echo "592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665  $S/PKITS_data.zip" | shasum -a 256 -c
mkdir -p crates/pki-core/tests/data/pkits && unzip -q "$S/PKITS_data.zip" 'certs/*' 'crls/*' -d crates/pki-core/tests/data/pkits/
ls crates/pki-core/tests/data/pkits/certs | wc -l; ls crates/pki-core/tests/data/pkits/crls | wc -l
```

Expected: `…: OK`, then `405` and `173`.
- [ ] **Step 2: Write `README.md`** with the provenance block above, the date retrieved, the two `unzip` paths, the statement that only `certs/` and `crls/` are vendored (no `pkcs12/`, `smime/`, `certpairs/`, LDIF), the `cases.tsv` format, and how the expectations map to the spec's "Validator bar (PKITS)".
- [ ] **Step 3: Write `cases.tsv`** by copying Appendix A verbatim, and write `tests/pkits.rs` with `pkits_all_cases` plus `#[test] fn pkits_all_files_parse()`. The second test asserts that every file in `certs/` parses with `Certificate::from_der` and every file in `crls/` with `Crl::from_der`.
- [ ] **Step 4: Run.** Run: `cargo test -p pki-core --test pkits -- --nocapture`. Expected: PASS for both tests. **Never edit `cases.tsv` to make a row pass.** A mismatch means the validator is wrong. If you believe a row is wrong (for example, a path that avoids the unsupported object validates), stop and report the row and your reasoning to the controller.
- [ ] **Step 5: Commit** `test(pki): NIST PKITS suite with every case mapped to the spec's validator bar`

---

### Task 12: Online fetching: AIA, CRLs and OCSP over plain HTTP

**Files:**
- Create: `crates/pki-core/src/fetch.rs`, `crates/pki-core/src/ocsp.rs` (replacing Task 8's shell); modify: `src/validate/mod.rs`

**Interfaces:**
- Consumes: `ValidationResult`, `ValidationInput`, `validate`, `extract_input`, `CertPool`, `Crl`, `OcspEvidence`, `AccessMethod`, `DistributionPoint` (Tasks 4–10).
- Produces (`fetch.rs`):
  - `#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)] pub enum FetchError` with these variants and messages:
    - `HttpsUnsupported(String)`: `{url} can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it.`
    - `UnsupportedScheme(String)`: `{url} isn't an http:// address, so it can't be fetched.`
    - `TooLarge`: `The response is larger than 16 MiB.`
    - `Http(u16)`: `The server answered {code}.`
    - `Network(String)`: `Couldn't connect: {detail}.`
  - `pub trait Fetcher: Send + Sync { fn get(&self, url: &str) -> Result<Vec<u8>, FetchError>; fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>, FetchError>; }`
  - `pub fn check_url(url: &str) -> Result<(), FetchError>`: `https://` → `HttpsUnsupported`, anything but `http://` → `UnsupportedScheme`. Case-insensitive scheme.
  - `pub struct HttpFetcher { pub timeout: Duration }`, `Default` 15 s. It is a `ureq::Agent` with `timeout_global` and `max_redirects(3)`. It calls `check_url` before any I/O, and reads bodies with `.with_config().limit(MAX_INPUT_BYTES as u64)`, mapping the limit error to `TooLarge`.
  - `pub struct MapFetcher { pub get: HashMap<String, Vec<u8>>, pub post: HashMap<String, Vec<u8>>, pub requests: Mutex<Vec<String>> }`: a missing URL gives `Http(404)`, and every call is logged. Tests use it.
  - `pub struct OfflineFetcher;`: every call gives `Network("network access is turned off")`. The app's test constructor uses it.
  - `#[derive(Debug, Clone)] pub struct FetchLogEntry { pub url: String, pub outcome: Result<String, String> }`. `Ok` texts: `Got {n} certificates`, `Got a CRL from {issuer}`, `OCSP: good`, `OCSP: revoked`, `OCSP: unknown`.
  - `#[derive(Debug, Clone, Default)] pub struct Fetched { pub certs: Vec<Arc<Certificate>>, pub crls: Vec<Arc<Crl>>, pub ocsp: Vec<OcspEvidence>, pub log: Vec<FetchLogEntry> }` with `requests(&self) -> usize`.
  - `pub fn validate_online(input: &ValidationInput, fetcher: &dyn Fetcher, already: &Fetched) -> (ValidationResult, Fetched)`
- Produces (`ocsp.rs`): `pub enum OcspStatus { Good, Revoked { time: DateTime<Utc>, reason: Option<RevocationReason> }, Unknown }`, `pub fn build_request(cert: &Certificate, issuer: &Certificate) -> Vec<u8>`, and `pub fn check_response(der: &[u8], cert: &Certificate, issuer: &Certificate, time: DateTime<Utc>) -> Result<OcspStatus, String>`.

**`validate_online`** runs up to 3 rounds. Each round validates with the input plus a `CertPool::new("fetched", fetched.certs)` source, `crls + fetched.crls` and `ocsp + fetched.ocsp`, then plans what to fetch next:
- **caIssuers:** when the result is not anchored, the `http(s)` URIs in the topmost certificate's AIA caIssuers. The body may be DER, PEM or PKCS#7 (`extract_input`).
- **CRLs:** for every non-anchor certificate whose Revocation check is `NotChecked`, or `Fail` with "No CRL", the fullName URIs of its CRL distribution points. These are fetched only when the certificate has no cRLIssuer/reasons.
- **OCSP:** the same certificates' AIA OCSP URIs. The request is `POST` with `application/ocsp-request`, and the issuer is the next certificate in the report.
- URLs already in `already.log` or in this call's log are not fetched again.

Every URL goes through `check_url`, so `https://` lands in the log as an error with no I/O. It stops when a round plans nothing new. It returns the final result and everything fetched, including `already`.

**OCSP:**
- **Request:** `OCSPRequest { tbsRequest { requestList: [ Request { CertID { SHA-1, SHA-1(issuer subject DER), SHA-1(issuer key bits), serial } } ] } }`. It has no nonce and no signature, and is encoded with `x509_ocsp` types (`der::Encode`).
- **Response checks:**
  - `responseStatus` must be successful; otherwise `Err("The responder answered {status name}.")`.
  - `responseType` must be id-pkix-ocsp-basic.
  - The signature is verified with `sig::verify` over the **original** `tbsResponseData` TLV. Take it with `DerReader` from the BasicOCSPResponse octets; never re-encode. The signer is either the issuer's key, or a certificate from `certs` (re-parsed with our `Certificate::from_der`) whose issuer matches the issuer's subject, whose signature verifies with the issuer's key, whose EKU has OCSPSigning `1.3.6.1.5.5.7.3.9`, and which is within its validity at `time`.
  - The SingleResponse must have a CertID equal to ours, recomputed with its hash algorithm (SHA-1 or SHA-256).
  - `thisUpdate <= time + 5 min`, and `nextUpdate` absent or `>= time − 5 min`; otherwise `Err("The OCSP response is out of date.")`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn https_is_rejected_before_any_io() {
    let start = std::time::Instant::now();
    assert!(matches!(HttpFetcher::default().get("https://192.0.2.1/x.crl"), Err(FetchError::HttpsUnsupported(_))));
    assert!(matches!(check_url("ldap://x"), Err(FetchError::UnsupportedScheme(_))));
    assert!(start.elapsed() < std::time::Duration::from_millis(100));
}
#[test] fn http_fetcher_get_and_caps_body_at_16_mib() { /* std::net::TcpListener on 127.0.0.1:0 in a thread answering
   GET /small with "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc" and GET /big with 17 MiB; assert Ok(b"abc") and Err(TooLarge); GET /missing → 404 → Http(404) */ }
#[test] fn ocsp_request_matches_openssl() {
    assert_eq!(build_request(&cert("leaf.pem"), &cert("int.pem")), std::fs::read(fixture_path("ocsp-req.der")).unwrap());
}
#[test] fn ocsp_responses() {
    let t = t("2040-01-01");
    assert!(matches!(check_response(&raw("ocsp-good.der"), &cert("leaf.pem"), &cert("int.pem"), t), Ok(OcspStatus::Good)));
    assert!(matches!(check_response(&raw("ocsp-revoked.der"), &cert("leaf-revoked.pem"), &cert("int.pem"), t), Ok(OcspStatus::Revoked { .. })));
    assert!(matches!(check_response(&raw("ocsp-delegated.der"), &cert("leaf.pem"), &cert("int.pem"), t), Ok(OcspStatus::Good)));
    assert!(check_response(&raw("ocsp-good.der"), &cert("leaf-revoked.pem"), &cert("int.pem"), t).is_err());
}
#[test] fn fetches_missing_issuer_and_ocsp() {
    let f = MapFetcher { get: [("http://ca.example.test/int.cer".to_string(), raw("int.pem"))].into(),
                         post: [("http://ocsp.example.test".to_string(), raw("ocsp-good.der"))].into(), requests: Default::default() };
    // target leaf.pem, anchors [root], no pool, BestEffort, time 2040-01-01
    let (r, fetched) = validate_online(&input, &f, &Fetched::default());
    assert_eq!(r.verdict, Verdict::Valid);
    assert_eq!(expl(&r, 0, CheckKind::Revocation), "Not revoked according to the OCSP responder at http://ocsp.example.test.");
    assert!(fetched.log.iter().any(|e| e.url == "http://ca.example.test/int.cer" && e.outcome.is_ok()));
}
#[test] fn garbage_ca_issuer_is_logged_not_fatal() {
    // MapFetcher serving b"<html>nope</html>" for the caIssuers URL → result Invalid (issuer not found), log entry Err, no panic
}
```

- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**.
- [ ] **Step 5: Commit** `feat(pki): user-triggered AIA, CRL and OCSP fetching over plain HTTP`

---

### Task 13: Cross-check against `openssl verify`

**Files:**
- Create: `crates/pki-core/tests/openssl_crosscheck.rs`

**Interfaces:**
- Consumes: the public pki-core API (Tasks 3–10). The test is independent of the committed fixtures.

**Behaviour:**
- **Finding openssl:** `fn openssl() -> Option<PathBuf>` checks `$OPENSSL`, then `/opt/homebrew/bin/openssl`, then `openssl` on `PATH`. It requires `openssl version` to report 3.4 or later (for `-not_before`). Otherwise the test prints `skipping openssl cross-check: OpenSSL 3.4 or later not found` and returns (passes).
- **Generated chains:** everything is generated in a `tempfile::tempdir()`. Root (RSA 2048) → intermediate (EC P-256, pathlen 0) → leaf (EC P-256, SAN `DNS:good.example.test`, EKU serverAuth). Validity is 2025-01-01 to 2035-01-01, except where a scenario says otherwise. Both CRLs (root's and the intermediate's) are generated with `openssl ca -gencrl`. The check time is `T = 2026-06-01T00:00:00Z` (1780272000).

| Scenario | Change | Expected (both tools) |
|---|---|---|
| `good` | none | valid |
| `expired` | leaf notAfter 2026-01-01 | invalid |
| `wrong_issuer` | leaf signed by a different key with the intermediate's subject name | invalid |
| `revoked` | leaf listed on the intermediate's CRL | invalid |
| `pathlen` | intermediate (pathlen 0) issues a sub-CA, which issues the leaf | invalid |
| `wrong_eku` | leaf EKU clientAuth only, purpose TLS server | invalid |
| `hostname` | verify `other.example.test` | invalid |

- **Our side:** `validate` with anchors = root, pool = intermediate(s), CRLs = both, `time = T`, `Purpose::TlsServer`, `hostname = Some("good.example.test")` (or the scenario's host), and `RevocationMode::Require`.
- **OpenSSL side:** `openssl verify -attime 1780272000 -purpose sslserver -verify_hostname {host} -crl_check_all -CRLfile crls.pem -CAfile root.pem -untrusted inter.pem leaf.pem`. Exit code 0 means valid.

- [ ] **Step 1: Write the test** `#[test] fn agrees_with_openssl_verify()`. It loops over the scenarios and asserts `(ours == Valid) == openssl_ok` and `ours == expected`, reporting every disagreement with both outputs.
- [ ] **Step 2: Run.** Run: `cargo test -p pki-core --test openssl_crosscheck -- --nocapture`. Expected: PASS here (openssl 4.1.1 present). Then run with `OPENSSL=/nonexistent` to see the skip message, still PASS.
- [ ] **Step 3: Commit** `test(pki): cross-check validation verdicts with openssl verify`

---

### Task 14: App plumbing: PKI state, screens, sidebar, commands, settings

**Files:**
- Create: `app/src/pki/mod.rs`, `app/tests/pki.rs`
- Modify: `app/Cargo.toml` (`pki-core` path dependency), `app/src/lib.rs`, `app/src/app.rs`, `app/src/shell.rs`, `app/src/commands.rs`, `app/src/state/settings.rs`, `app/tests/snapshots/*.png` (regenerated)

**Interfaces:**
- Consumes: `pki_core::{source::{extract, Extracted}, trust::{RootsProvider, OsRoots, FixedRoots}, fetch::{Fetcher, HttpFetcher, OfflineFetcher}}`.
- Produces:
  - `Screen::Certificates` and `Screen::Validate` in `app::Screen`.
  - `RustyApp` gains `pub pki: crate::pki::PkiState` and `pub clock: Option<chrono::DateTime<chrono::Utc>>`, plus `pub fn now(&self) -> DateTime<Utc>` (the clock, else `Utc::now()`).
  - `crate::pki`:
    - `pub struct PkiState { pub cache: HashMap<u64, (u64, Arc<Extracted>)>, pub roots: Arc<dyn RootsProvider>, pub fetcher: Arc<dyn Fetcher>, pub jobs: JobRunner, pub certs: cert_list::CertListState, pub validate: validate_view::ValidateState }`. `cert_list` and `validate_view` start as empty `Default` structs, filled by Tasks 16–17.
    - `pub fn extracted(app: &mut RustyApp, tab_index: usize) -> Option<Arc<Extracted>>`: `None` when the tab has no doc. It is cached by `(uid, doc_generation)`, and entries for closed tabs are dropped on access.
    - `pub enum JobRunner { Inline, Threaded }`
    - `pub struct Job<T> { … }` with `pub fn spawn<T: Send + 'static>(runner: &JobRunner, ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Job<T>` and `pub fn poll(&mut self) -> Option<T>`. `Inline` runs `f` immediately. `Threaded` uses `std::thread` and `mpsc`, and calls `ctx.request_repaint()` when done.
    - `pub fn status_text(app: &mut RustyApp) -> Option<String>`: the status-bar text for the Certificates and Validate screens (filled by Tasks 16 and 18).
  - `Settings` gains `pub validate: ValidatePrefs`. `#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)] #[serde(default)] pub struct ValidatePrefs { pub purpose: String, pub trust: TrustPref, pub anchor_file: Option<PathBuf> }`, where `pub enum TrustPref { #[default] OsRoots, AnchorFile, Both }` and an empty `purpose` means `tls-server`.
  - `RustyApp::new` uses `OsRoots`, `HttpFetcher::default()` and `JobRunner::Threaded`. `new_for_test` uses `FixedRoots(vec![])`, `OfflineFetcher` and `JobRunner::Inline`.

**Behaviour:**
- **Sidebar**, in order: Workbench (`nav-workbench`), Certificates (`nav-certificates`), Validate (`nav-validate`), Tools (`nav-tools`), Settings (`settings`). Keys, Requests, CRLs and Templates are not shown. Until Tasks 16–17, the new screens show only their heading via `shell::heading`.
- **Commands** (registry order, after `about`): `certificates` "Certificates" (`nav-certificates`), `validate` "Validate" (`nav-validate`), `export-report` "Export validation report" (`export`; `enabled` only when a validation result exists). Update the `COMMANDS` array length. `run` switches screens; `export-report` calls `validate_view::export_dialog` (Task 17; a no-op stub until then).
- **Status bar:** `shell::status_bar` shows `pki::status_text` on those two screens.

- [ ] **Step 1: Write failing tests** (`app/tests/pki.rs`; copy the `harness()` helper from `ui.rs`)

```rust
#[test] fn sidebar_has_certificates_and_validate() {
    let mut h = harness();
    h.get_by_label("Certificates").click(); h.run();
    assert_eq!(h.state().screen, Screen::Certificates);
    h.get_by_label("Validate").click(); h.run();
    assert_eq!(h.state().screen, Screen::Validate);
    assert!(h.query_by_label("Keys").is_none() && h.query_by_label("Templates").is_none());
}
#[test] fn extraction_is_cached_per_generation() {
    let mut h = harness();
    h.state_mut().open_bytes("chain.p7b".into(), fixture("chain.p7b"), None);
    let a = rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    let b = rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    assert!(Arc::ptr_eq(&a, &b)); assert_eq!(a.certificates().count(), 3);
    h.state_mut().tabs[0].doc_changed();
    assert!(!Arc::ptr_eq(&a, &rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap()));
}
#[test] fn palette_lists_new_commands() {
    assert!(rusty_asn1::commands::filter("valid").iter().any(|c| c.label == "Validate"));
    assert!(rusty_asn1::commands::filter("certif").iter().any(|c| c.label == "Certificates"));
}
```

Plus a unit test in `settings.rs`, `validate_prefs_roundtrip`: save `ValidatePrefs { purpose: "email".into(), trust: TrustPref::Both, anchor_file: Some("/a.pem".into()) }` and load it back unchanged. A `settings.json` without the field loads the default.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**.
- [ ] **Step 4: Run the tests and regenerate snapshots.** Run: `cargo test -p rusty-asn1`. The M1 snapshot tests fail only because the sidebar gained two items. Regenerate with `UPDATE_SNAPSHOTS=1 cargo test -p rusty-asn1`, open each changed PNG under `app/tests/snapshots/`, and confirm the only change is the sidebar. Expected: PASS.
- [ ] **Step 5: Commit** `feat(app): Certificates and Validate screens in the sidebar, PKI state and jobs`

---

### Task 15: Detail views and the workbench "Certificate" view

**Files:**
- Create: `app/src/pki/detail.rs`
- Modify: `app/src/workbench/tab.rs` (`TabView::Pki`, `pki_selected`), `app/src/workbench/input_panel.rs` (`view_switch`), `app/src/shell.rs` (`document`), `app/src/pki/mod.rs`

**Interfaces:**
- Consumes: `extracted` (Task 14); `Certificate`, `Crl`, `Csr`, `ext::describe`, `Spki::describe`, `signature_algorithm_name`, `colon_hex`, `SigOutcome` (Tasks 3–6); `OidRegistry::name` for unknown extension names; `icons::{entity, status, ui}`.
- Produces:
  - `TabView::Pki` and `DocTab.pki_selected: usize`.
  - `pub enum DetailAction { OpenInWorkbench { offset: usize }, Validate { item: usize } }`
  - `pub fn show_item(ui: &mut egui::Ui, item: &pki_core::source::Item, index: usize, now: DateTime<Utc>, oids: &OidRegistry) -> Vec<DetailAction>`
  - `pub fn status_line(cert: &Certificate, now: DateTime<Utc>) -> (&'static str /* status icon */, String)`:
    - not yet valid → `("not-yet-valid", "Not valid until {not_before:%Y-%m-%d}")`;
    - expired → `("expired", "Expired {n} days ago")` (`1 day`, or `today` when 0);
    - otherwise `("valid", "Valid for {n} more days")`.
  - `pub fn validity_fraction(cert: &Certificate, now: DateTime<Utc>) -> f32`, clamped to 0–1.
  - `pub fn open_in_workbench(app: &mut RustyApp, tab_uid: u64, offset: usize)`: activates the tab, sets `Screen::Workbench` and `TabView::Tree`, selects `tree.node_at(offset)`, reveals it, sets `scroll_to_selected`, and marks the session changed.

**Layout** (mockup 22, right pane):
- **Header:** the entity icon for `role()` at 48 pt; `display_name` in semibold 22 pt; under it, the status icon with the status line, coloured Patina verdigris, brass or crimson for valid, expired/not-yet-valid or invalid; then `Issued by {issuer display name}`.
- **Buttons, right-aligned:** a primary `Validate` button (rust fill, `nav-validate` icon) and `Open in ASN.1 workbench` (`nav-workbench` icon).
- **Summary card** (`egui::Frame::group`, Grid with two columns):
  - Subject, Issuer;
  - Key (`spki.describe()`) and Signature (algorithm name) on one row;
  - Serial in JetBrains Mono;
  - Validity: a 6 pt bar (brass fill to `validity_fraction`, a crimson tick and the label `Today` at `now`, clamped to the bar), with `not_before` and `not_after` dates under its ends;
  - SHA-256 and SHA-1 in JetBrains Mono, with SHA-256 truncated to the row width with `…`. Each row has a `copy` icon button (`alt_text` `Copy SHA-256` / `Copy SHA-1`) that calls `ui.ctx().copy_text`.
- **Extensions:** an `Extensions` heading, then one collapsible row per extension: chevron, name (`ExtDisplay.name`, else `OidRegistry::name`, else the dotted OID), a `critical` pill (crimson text on a crimson 12% fill) when critical, and the summary. Expanding shows `details` as a two-column grid, `error` in crimson, and `OID {dotted}`.
- **CSR view:** the same header (entity icon `csr`, title = subject CN or DN, status line `Signature valid` / `Signature doesn't verify` / the Unsupported text from `verify_self_signature`). The card shows Subject, Key, Signature algorithm and SHA-256 of the request. Then `Requested extensions` (same rows) and `Attributes` (OID name and value; challengePassword shown as `(hidden)`). Buttons: `Open in ASN.1 workbench`.
- **CRL view:** entity icon `crl`, title `CRL from {issuer display}`, a status line from `next_update` (`Next update in {n} days` / `Out of date since {date}` / `No next update`). The card shows Issuer, This update, Next update, CRL number, Signature and the entry count (`{n} revoked certificates`, `1 revoked certificate`). Then `Extensions`, then a virtualised table (`egui_extras::TableBuilder`, 20 pt rows) with columns Serial, Revoked on and Reason.
- **PKCS#12:** the `pkcs12-bundle` entity icon, the title `PKCS#12 file`, and the body `This file is password-protected. Its structure is shown in the workbench; its certificates can't be listed here.`
- **Workbench integration:**
  - `view_switch` adds a third segment, labelled `extracted.segment_label()`, when that is `Some`. Clicking it sets `TabView::Pki`.
  - In `TabView::Pki`, `shell::document` shows a 260 pt left list of items when there is more than one (entity icon, display name, kind label), plus the detail of `items[pki_selected]` (clamped).
  - `DetailAction::OpenInWorkbench` → `open_in_workbench(app, tab.uid, offset)`.
  - `DetailAction::Validate` → `validate_view::set_target_from_tab(app, tab.uid, item)`, then `Screen::Validate`, then `validate_view::run(app)` (Task 17; a stub that only switches screens until then).

- [ ] **Step 1: Write failing tests**

Unit tests in `detail.rs`: `status_line` for leaf.pem at 2024-06-01 (`Not valid until 2025-01-01`), 2026-06-01 (`Valid for 6789 more days`, computed by the test as `(not_after − now).num_days()`) and 2045-01-31 (`Expired 30 days ago`). `validity_fraction` at notBefore gives 0.0, and two days past notAfter gives 1.0.

UI tests in `app/tests/pki.rs` (`h.state_mut().clock = Some(t("2026-06-01"))` first):
- `certificate_view_in_workbench`: `open_bytes("leaf.pem", …)`, click `Certificate`. Assert the labels `api.example.test`, `EC P-256`, `ecdsa-with-SHA384`, `4F:1C:93:0A:7E:22:D1:08`, `Key usage`, `critical`, `Not a CA` and `Open in ASN.1 workbench` exist. Take the snapshot `cert_detail` (light).
- `open_in_workbench_selects_the_certificate`: open `chain.p7b`, click `Certificates`, click the list row `Rusty Test Issuing CA`, then click `Open in ASN.1 workbench`. Assert `tab.view == TabView::Tree` and that the selected node's `start` equals the extracted item's offset.
- `crl_view_lists_entries`: open `int.crl`, click `CRL`; labels `1 revoked certificate` and `key compromise` exist.
- `pkcs12_view_explains`: open the sample `PKCS12.pfx`, click `Certificates`; the label containing `password-protected` exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, view `cert_detail.png` and compare it with mockup 22's right pane.**
- [ ] **Step 5: Commit** `feat(app): certificate, CSR and CRL detail views in the workbench`

---

### Task 16: Certificates screen

**Files:**
- Create: `app/src/pki/cert_list.rs`; modify: `app/src/pki/mod.rs` (status text), `app/src/shell.rs`

**Interfaces:**
- Consumes: `extracted`, `detail::show_item`, `status_line`, `open_in_workbench` (Tasks 14–15).
- Produces:
  - `#[derive(Default)] pub struct CertListState { pub filter: String, pub sort: CertSort, pub selected: Option<[u8; 32]>, pub collapsed: HashSet<[u8; 32]> }` and `#[derive(Default, Clone, Copy, PartialEq, Eq)] pub enum CertSort { #[default] Name, Expiry }`.
  - `#[derive(Clone)] pub struct ListedCert { pub cert: Arc<Certificate>, pub tab_uid: u64, pub tab_name: String, pub item: usize, pub offset: usize }`
  - `pub fn collect(app: &mut RustyApp) -> Vec<ListedCert>`: tabs in order, items in order, deduplicated by SHA-256 (the first occurrence wins).
  - `pub struct CertNode { pub index: usize, pub children: Vec<CertNode> }` and `pub fn hierarchy(certs: &[ListedCert], sort: CertSort) -> Vec<CertNode>`
  - `pub fn matches_filter(cert: &Certificate, query: &str) -> bool`
  - `pub fn show(ui: &mut egui::Ui, app: &mut RustyApp)`

**Rules:**
- **`hierarchy`:** a certificate's parent is another listed certificate (not itself) whose subject `matches` its issuer. When several qualify, prefer the one whose SKI equals its AKI, then the first. Self-issued certificates have no parent. A parent that would create a cycle is dropped. Roots and children are sorted by `display_name` (case-insensitive) or by `not_after`.
- **`matches_filter`:** a case-insensitive substring test over `display_name`, `subject.display()`, `issuer.display()` and the serial hex both with and without colons. An empty query matches everything.

**Layout** (mockup 22, left pane, 380 pt):
- **Header:** title `Certificates` and subtitle `from {m} open files` (`1 open file`).
- **Controls:** a filter field (`filter` icon, hint `Filter by name, issuer or serial`) and a `sort` icon button toggling Name/Expiry (tooltip `Sort by name` / `Sort by expiry date`).
- **Columns:** `Name` and `Expires`.
- **Rows:**
  - Rows are 30 pt high, with the tree indented 18 pt per level and a chevron for nodes with children (collapsing is keyed by SHA-256). With a filter, the list is flat.
  - Each row shows the entity icon for `role()`, then `display_name`, then a status badge (`status_line` icon) and `not_after` as `%Y-%m-%d` in JetBrains Mono.
  - Clicking selects the certificate; the right pane shows `detail::show_item` for it.
  - Its `Validate` button behaves as in Task 15, and `Open in ASN.1 workbench` calls `open_in_workbench(app, tab_uid, offset)`.
- **Empty state:** the `empty-workspace` illustration, title `No certificates open`, body `Open a certificate, bundle or PKCS#7 file to see it here.`, and an `Open file…` button (`open::open_dialog`).
- **Status bar:** `{n} certificates in {m} open files` (singular forms `1 certificate`, `1 open file`).

- [ ] **Step 1: Write failing tests**

Unit tests in `cert_list.rs`:
- `hierarchy_nests_by_issuer`: listed `[leaf, root, int, leaf2, int2]` gives one root `Rusty Test Root CA` with child `Rusty Test Issuing CA`, whose children are `api.example.test` and `Rusty Test Sub CA` (sorted by name), and the latter's child is `deep.example.test`.
- `filter_matches_serial_with_or_without_colons`: `4f1c930a` and `4F:1C:93` both match leaf; `nomatch` doesn't.

UI tests:
- `certificates_screen_lists_open_certs`: open `bundle.pem` and the sample `X509.cer`, click `Certificates`. Labels `4 certificates in 2 open files`, `Rusty Test Root CA` and `100` (X509.cer's CN) exist. Click `api.example.test`; `Open in ASN.1 workbench` exists. Snapshot `certificates_screen`.
- `filter_narrows_list`: type `issuing` into the filter; `Rusty Test Issuing CA` exists and `api.example.test` does not.
- `certificates_empty_state`: no tabs; `No certificates open` exists.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass and compare the snapshot with mockup 22.**
- [ ] **Step 5: Commit** `feat(app): Certificates screen with issuer tree, filter and details`

---

### Task 17: Validate screen

**Files:**
- Create: `app/src/pki/validate_view.rs`; modify: `app/src/pki/mod.rs`, `app/src/workbench/open.rs` (drop routing), `app/src/shell.rs`, `app/src/commands.rs`

**Interfaces:**
- Consumes: `pki_core::{validate::*, report::to_text, trust::anchors_from_bytes, store::{CertPool, TrustAnchors}, source::extract_input}`; `collect` (Task 16); `JobRunner`/`Job`, `ValidatePrefs`, `app.now()` (Task 14); `save::write_file_atomic`; `icons::{status, illustration}`.
- Produces:
  - `pub struct Target { pub name: String, pub extracted: Arc<Extracted>, pub leaf: usize, pub tab_uid: Option<u64> }`. `leaf` is an index into `extracted.items`.
  - `#[derive(Default)] pub struct ValidateState { pub target: Option<Target>, pub hostname: String, pub at_now: bool, pub at_text: String, pub at_error: Option<String>, pub anchor_certs: Option<Result<Vec<Arc<Certificate>>, String>>, pub session_anchors: Vec<Arc<Certificate>>, pub os_roots: Option<Result<Arc<Vec<Arc<Certificate>>>, String>>, pub result: Option<ValidationResult>, pub fetched: Fetched, pub validated_at: Option<DateTime<Utc>>, pub pending: Option<Pending> }`. `Pending` is introduced in Task 18; in this task, use a private placeholder `enum Pending {}`. `at_now` defaults to true.
  - `pub fn choose_leaf(certs: &[Arc<Certificate>]) -> usize`: the first certificate that is not the issuer of any other certificate in the list (subject `matches` the other's issuer, ignoring itself), preferring non-CA certificates; if there is none, 0.
  - `pub fn parse_at(text: &str) -> Result<DateTime<Utc>, String>`: accepts `YYYY-MM-DD` (00:00 UTC) or `YYYY-MM-DD HH:MM`. Error: `Enter a date as YYYY-MM-DD, optionally followed by HH:MM (UTC).`
  - `pub fn set_target_from_bytes(app: &mut RustyApp, name: String, raw: &[u8]) -> Result<(), String>`. It reads with `extract_input`; no certificate gives `"{name}" has no certificates to validate.` It clears `result`.
  - `pub fn set_target_from_tab(app: &mut RustyApp, tab_uid: u64, item: usize)`
  - `pub fn run(app: &mut RustyApp)`
  - `pub fn export_report_to(app: &RustyApp, path: &Path) -> std::io::Result<()>` and `pub fn export_dialog(app: &mut RustyApp)` (rfd save dialog, default name `validation-report.txt`, success toast `Saved {file name}`, error toast `Couldn't save the report: {error}.`)
  - `pub fn trust_root(app: &mut RustyApp, cert: Arc<Certificate>)`: pushes it to `session_anchors` and calls `run`.
  - `open.rs`: `pub fn handle_dropped_files(app: &mut RustyApp, files: Vec<egui::DroppedFile>)`, which `handle_dropped` now calls. On `Screen::Validate`, each file (read through the capped reader, path or bytes) goes to `set_target_from_bytes` (errors as toasts) and no tab opens. On other screens the M1 behaviour stays.

**`run(app)`** builds a `ValidationInput`:
- `target` = the target's leaf;
- `sources` = `[CertPool::new(target name, the other certificates in the target's extraction), CertPool::new("open documents", certificates of every other open tab via collect, excluding the target's tab), CertPool::new("fetched", fetched.certs)]`;
- `crls` = the CRLs of the target's extraction, of every open tab and of `fetched.crls`;
- `ocsp` = `fetched.ocsp`;
- `time` = `app.now()`, or `parse_at(at_text)` when `!at_now` (on error, set `at_error` and stop);
- `purpose` = from prefs;
- `hostname` = trimmed `hostname` when `TlsServer` and non-empty;
- `revocation = BestEffort`, `policy` = default.

**Anchors by `TrustPref`:**
- `OsRoots`: `TrustAnchors::new("OS trust store", roots)`. In this task, roots come from `app.pki.roots.load()` synchronously; Task 18 moves this to a job.
- `AnchorFile`: `TrustAnchors::new({file name}, anchor_certs)`. With no file chosen, `Validate` is disabled with the hover text `Choose an anchor file first.`
- `Both`: the merge, labelled `OS trust store and {file name}`.
- `session_anchors` are merged into all three, with ` and certificates you trusted for this session` appended to the label.

Then `validate(&input)` (via `Job::spawn` with the app's runner) stores `result` and sets `validated_at = Utc::now()` (or the clock).

**Layout** (mockup 23):
- **Top bar** (one row, 56 pt):
  - `Purpose` combo with the five labels;
  - `Hostname` text field, shown only for TLS server, hint `api.example.com`;
  - `At` combo `Now` / `Date…`; when Date, a 140 pt text field, with `at_error` in crimson under it;
  - `Trust` combo `OS roots` / `Anchor file` / `OS roots + anchor file`; when a file is involved, a button showing the file name, or `Choose anchor file…`, which opens rfd and reads the file with the capped reader and `anchors_from_bytes`, saving `anchor_file` in prefs;
  - a primary `Validate` button (rust fill, `nav-validate` icon) at the right.
  - Every change saves `ValidatePrefs`.
- **No target:** the `validate-ready` illustration, title `Validate a certificate`, body `Drop a certificate or bundle here, or pick one you have open.`, and the buttons `Open file…` (rfd → `set_target_from_bytes`) and `Choose from open documents` (a menu of `collect()` entries labelled `{display_name} — {tab name}` → `set_target_from_tab`).
- **Target but no result:** the target's name and leaf `display_name`, `Change…` (the same two actions), and the hint `Press Validate to check it.`
- **Result, left column (50%):**
  - Heading `Chain` and a secondary-colour subtitle `built from {target name}` + ` and open documents` when any open-documents certificate was used + ` and online sources` when any fetched one was.
  - One card per `CertReport`, leaf first: `Frame::group`, 72 pt tall, with a 1.5 pt border in the badge colour for Fail/Expired/Revoked and a neutral border otherwise. Inside: the entity icon for `role()`, the `display_name` (semibold), a subtitle (`Leaf` for index 0 when not the anchor, `Intermediate CA`, or `Trust anchor ({anchors_label})`) and, on the right, the status badge icon with `badge().label()`.
  - Between cards, the link row: the `link.icon()` UI icon and `link.label()`.
  - An Untrusted card has a `Trust this root` button → `trust_root`.
  - Under the chain: the `validate-pass` or `validate-fail` illustration (`validate-fail` also for Unsupported), `heading()` in 22 pt (verdigris / crimson / brass), `body()`, and an `Export report` button (`export` icon).
- **Result, right column:** the heading `Checks` and the subtitle `for {purpose label}, at {now|date}`. Then a scroll area with a 34 pt group header row per certificate (`display_name`) and one row per check: the status icon (`valid` Pass, `invalid` Fail, `unsupported` Unsupported, `info` NotChecked), the check label (crimson when Fail), and the explanation (wrapping).

- [ ] **Step 1: Write failing tests**

Unit tests in `validate_view.rs`:
- `parse_at_accepts_two_forms`: `2026-12-19` → `2026-12-19 00:00:00 UTC`; `2026-12-19 10:42` → `10:42:00`; `19/12/2026` → `Err` with the exact copy.
- `choose_leaf_from_unordered_bundle`: certificates of `bundle.pem` in file order (root, leaf, int, leaf) → index 1; `[root]` → 0.

UI tests (`app/tests/pki.rs`):
- `validate_fixture_chain_valid`:
  - Write `root.pem` into a temp file and set `prefs.trust = AnchorFile` with that path. `set_target_from_bytes(app, "bundle.pem", …)`, purpose TLS server, hostname `api.example.test`, clock 2026-06-01, then click `Validate`.
  - Labels `Valid`, `All 3 certificates passed every check. Revocation wasn't checked for 2 of them.`, `Signature verified` and `api.example.test matches a DNS name in the SAN.` exist.
  - `h.state().tabs.is_empty()`.
- `untrusted_root_then_trust_this_root`:
  - Target = the sample `PKCS7_Certs.p7b`, purpose Any, `At` date `2019-03-01`, trust `OsRoots` (FixedRoots empty). Click `Validate`.
  - The label containing `isn't one of your trust anchors` exists. Click `Trust this root`; the label `Valid` exists.
- `expired_chain_reports_and_exports`:
  - The same target and trusted root at clock 2026-12-19, then click `Validate`. `Validation failed` and `2 of 3 certificates have a problem.` exist.
  - `export_report_to(tmp)` writes text that starts with `Rusty ASN.1 validation report\n` and contains `FAIL         Validity: Expired on 2019-06-15 19:39:54 UTC`.
  - Take snapshot `validate_failed`, switch the theme, and take `validate_failed_dark`.
- `drop_on_validate_sets_target_without_tab`: on the Validate screen, `open::handle_dropped_files(app, vec![DroppedFile { bytes: Some(leaf bytes.into()), name: "leaf.pem".into(), ..Default::default() }])`. Assert the target is set and `tabs.is_empty()`. On the Workbench screen the same call opens a tab.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass, view both snapshots and compare them with mockup 23.**
- [ ] **Step 5: Commit** `feat(app): Validate screen with chain cards, per-check report and export`

---

### Task 18: OS roots in the background and "Fetch online…"

**Files:**
- Modify: `app/src/pki/validate_view.rs`, `app/src/pki/mod.rs`

**Interfaces:**
- Consumes: `Job`, `JobRunner` (Task 14); `validate_online`, `Fetched`, `FetchLogEntry` (Task 12); `RootsProvider` (Task 7).
- Produces:
  - `pub enum Pending { Roots(Job<Result<Vec<Arc<Certificate>>, String>>), Validation(Job<ValidationResult>), Online(Job<(ValidationResult, Fetched)>) }` (it replaces Task 17's placeholder)
  - `pub fn fetch_online(app: &mut RustyApp)`
  - `pub fn poll(app: &mut RustyApp)`, called every frame from `shell::show`.

**Behaviour:**
- **OS roots:**
  - Pressing `Validate` with OS roots involved and `os_roots == None` spawns `Pending::Roots` (`roots.load()`). The chain column shows the `pending` status icon with `Loading the OS trust store…`.
  - When it finishes, `os_roots` is set and validation continues automatically.
  - On `Err(text)`, the result area shows that text in crimson and nothing is validated.
  - Roots are loaded once per app run.
- **Fetch online:**
  - A `Fetch online…` button (`fetch-online` icon) appears under the summary when the result has any `IssuerNotFound` link or any Revocation `NotChecked`.
  - It spawns `Pending::Online(validate_online(&input, fetcher, &fetched))`. While it runs, the summary shows `Fetching from the network…` with the `pending` icon, and every control is disabled.
  - When it finishes, `result` and `fetched` are replaced.
  - A `Network log` collapsing section lists `fetched.log` (`url` in JetBrains Mono, outcome in secondary or crimson).
  - No network access happens anywhere else.
- **Status bar** (Validate screen): before the first run, nothing. Afterwards: `Validated at {validated_at display}`, then ` · no network used` when `fetched.requests() == 0`, otherwise ` · {n} network requests` (`1 network request`).

- [ ] **Step 1: Write failing tests**

UI tests:
- `os_roots_used_as_anchors`: set `app.pki.roots = Arc::new(FixedRoots(vec![root]))` and trust `OsRoots`, target `bundle.pem`, clock 2026-06-01, then click `Validate`. `Valid` and `Trust anchor (OS trust store)` exist.
- `fetch_online_finds_missing_issuer`:
  - Set `app.pki.fetcher = Arc::new(MapFetcher { get: {"http://ca.example.test/int.cer": int DER}, post: {"http://ocsp.example.test": ocsp-good.der}, .. })`.
  - Target = `leaf.pem` alone, trust = anchor file root, clock 2040-01-01, then click `Validate`. The label containing `No issuer certificate was found` exists.
  - Click `Fetch online…`. `Valid` and `Not revoked according to the OCSP responder at http://ocsp.example.test.` exist, and the status-bar label contains `· 2 network requests` (one GET, one POST; the root CRL and the intermediate's OCSP have no URL served, and their 404s count as requests: assert the exact count the log reports, `fetched.requests()`).
- `offline_fetcher_reports_errors`: with the default `OfflineFetcher`, `Fetch online…` leaves the verdict Invalid, and `Network log` lists `Couldn't connect: network access is turned off.`

Unit test in `pki/mod.rs`, `threaded_job_delivers`: `Job::spawn(&JobRunner::Threaded, &ctx, || 42)`, then poll in a loop with a 1 ms sleep (at most 2 s); it gets `Some(42)`.
- [ ] **Step 2: Confirm the tests fail.** Then **Step 3: Implement**, **Step 4: confirm they pass**.
- [ ] **Step 5: Commit** `feat(app): background OS trust store loading and user-triggered online fetching`

---

### Task 19: README, NOTICE and milestone verification

**Files:**
- Modify: `README.md`, `NOTICE.md`, `app/tests/smoke.rs`

- [ ] **Step 1: NOTICE.md.** Add a row for NIST PKITS test data (`Public domain (US government work, 17 U.S.C. §105)`, `crates/pki-core/tests/data/pkits/`, test data only, not shipped in the binary). Add a section `Rust crates used for cryptography and networking`, a table with crate, version and licence:
  - der, spki, const-oid, x509-cert, x509-ocsp, rsa, p256, p384, p521, k256, bp256, bp384, ecdsa, dsa, crypto-bigint and signature: `Apache-2.0 OR MIT`;
  - ed25519-dalek and curve25519-dalek: `BSD-3-Clause`;
  - rustls-native-certs: `Apache-2.0 OR ISC OR MIT`;
  - ureq: `MIT OR Apache-2.0`.

  Take the versions from `Cargo.lock` with `cargo metadata`, and check that every licence matches `cargo metadata --format-version 1` output. The About screen renders NOTICE.md, so run the About snapshot test and view it.
- [ ] **Step 2: README.md.**
  - Rename "Features (milestone 1)" to "Features" with subsections for milestones 1 and 2. Describe the certificate view, the Certificates screen, the Validate screen, the supported and unsupported features (copy the spec's "Validator bar", adding that "partitioned CRL distribution points" means onlySomeReasons/reasons, while IDP fullName matching and onlyContainsUserCerts/onlyContainsCACerts are supported), the signature algorithms, and that online fetching is http-only and user-triggered.
  - In "Test", add `cargo test -p pki-core --test pkits`, the openssl cross-check (and its skip behaviour), and `sh tools/gen_pki_fixtures.sh`.
  - Update "Project layout" with `crates/pki-core` and "Roadmap" (M2 done, M3 next).
- [ ] **Step 3: Milestone smoke test.** Add `#[test] fn milestone2_smoke()` to `app/tests/smoke.rs`. It drives the real app with clock 2026-06-01:
  1. Open `bundle.pem`, `chain.p7b`, `int.crl` and `req.csr`. Each tab offers its segment (`Certificates`, `Certificates`, `CRL`, `Request`).
  2. In the `chain.p7b` Certificate view, `Open in ASN.1 workbench` selects the certificate's node.
  3. The Certificates screen shows `3 certificates in 2 open files` (bundle.pem and chain.p7b deduplicate to the same three).
  4. Click the leaf, then `Validate`. With trust = anchor file root.pem and hostname `api.example.test`, the result is `Valid`, and the leaf's Revocation is `Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01.` (int.crl is an open document).
  5. Set `At` to `2050-01-01`: `Validation failed`.
  6. `export_report_to` writes the report.
  7. Close every tab: the Certificates screen shows `No certificates open`.
- [ ] **Step 4: Full verification.**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check`. Expected: all pass, including `no_c_deps`, `pkits` and `openssl_crosscheck`.
  Run: `cargo build --release -p rusty-asn1`. Launch the release binary with `crates/pki-core/tests/data/fixtures/bundle.pem` (the `run` skill), switch to the Certificates and Validate screens, run a validation against the real OS trust store (expect the test root's card to show Untrusted with `isn't one of your trust anchors`), and take a screenshot. Close only the process you started.
- [ ] **Step 5: Commit** `docs: README and notices for milestone 2`

---

## Spec conflicts and clarifications (for the controller)

1. **Key crates vs. reality.** The spec lists `x509-cert` and `cms` for parsing. `der 0.8.3`, and so `x509-cert 0.3.2`, can't represent UTCTime years before 1970: it rejects PKITS 4.2.3, a *valid* case. `cms` exists only as `0.3.0-rc.2`. This plan keeps `x509-cert` for extension values and parses the outer structures itself. `x509-ocsp` is also only an RC (`0.3.0-rc.1`, pinned exactly).
2. **"Partitioned CRL distribution points" (resolved by controller ruling).** It is read narrowly. IDP fullName matching (RFC 5280 §6.3.3 (b)(2)) and onlyContainsUserCerts/onlyContainsCACerts are supported. onlySomeReasons/reasons, indirectCRL/cRLIssuer, onlyContainsAttributeCerts, nameRelativeToCRLIssuer, delta CRLs and freshestCRL stay unsupported. As a result, CRLs from real CAs (DigiCert, Microsoft AD CS) are usable, and PKITS 4.5.3–4.5.8, 4.14.1–4.14.3 and 4.14.11–4.14.13 are now pass/fail rows. The README should state the narrowed reading next to the spec's validator bar.
3. **Chain-building order.** Spec C says "workspace, then opened file, then OS trust roots, then AIA". The plan treats OS roots as trust anchors only (when chosen), not as intermediates, and adds "other open documents" after the opened file.
4. **Policy inputs vs. "requireExplicitPolicy unsupported".** The *extensions* policyMappings, policyConstraints and inhibitAnyPolicy are reported as unsupported. The validator still supports the *inputs* `initial-explicit-policy` and `initial-policy-set`, because PKITS 4.8 needs them for its supported "certificate policies without mapping" cases. The app always uses any-policy with explicit off.
5. **Stricter than RFC 5280, in the fail-closed direction:**
   - trust-anchor certificates must be within their validity period (OpenSSL does the same);
   - an intermediate's EKU restricts the purpose;
   - hostname checks never fall back to the subject CN;
   - v1/v2 intermediates are never CAs.
6. **Brainpool/Ed448.** brainpoolP256r1/P384r1 verification is supported (`bp256`/`bp384 0.14.0` are stable RustCrypto releases). Ed448 (prerelease only) and brainpoolP512r1 (no RustCrypto crate) are "unsupported algorithm".
7. The spec's PKCS#12 viewing and "workspace CAs" trust option are deferred to M3 (see Scope rulings). Mockup 23's "OS roots + workspace" and "Trust anchor (workspace)" are rendered with the M2 labels.

---

## Appendix A: `crates/pki-core/tests/data/pkits/cases.tsv`

Copy the block below verbatim (tab-separated; 241 rows; no header).

```tsv
4.1.1	-	pass	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.1.2	-	fail	BadSignedCACert.crt BadSignedCACRL.crl InvalidCASignatureTest2EE.crt
4.1.3	-	fail	GoodCACert.crt GoodCACRL.crl InvalidEESignatureTest3EE.crt
4.1.4	-	pass	DSACACert.crt DSACACRL.crl ValidDSASignaturesTest4EE.crt
4.1.5	-	pass	DSACACert.crt DSACACRL.crl DSAParametersInheritedCACert.crt DSAParametersInheritedCACRL.crl ValidDSAParameterInheritanceTest5EE.crt
4.1.6	-	fail	DSACACert.crt DSACACRL.crl InvalidDSASignatureTest6EE.crt
4.2.1	-	fail	BadnotBeforeDateCACert.crt BadnotBeforeDateCACRL.crl InvalidCAnotBeforeDateTest1EE.crt
4.2.2	-	fail	GoodCACert.crt GoodCACRL.crl InvalidEEnotBeforeDateTest2EE.crt
4.2.3	-	pass	GoodCACert.crt GoodCACRL.crl Validpre2000UTCnotBeforeDateTest3EE.crt
4.2.4	-	pass	GoodCACert.crt GoodCACRL.crl ValidGeneralizedTimenotBeforeDateTest4EE.crt
4.2.5	-	fail	BadnotAfterDateCACert.crt BadnotAfterDateCACRL.crl InvalidCAnotAfterDateTest5EE.crt
4.2.6	-	fail	GoodCACert.crt GoodCACRL.crl InvalidEEnotAfterDateTest6EE.crt
4.2.7	-	fail	GoodCACert.crt GoodCACRL.crl Invalidpre2000UTCEEnotAfterDateTest7EE.crt
4.2.8	-	pass	GoodCACert.crt GoodCACRL.crl ValidGeneralizedTimenotAfterDateTest8EE.crt
4.3.1	-	fail	GoodCACert.crt GoodCACRL.crl InvalidNameChainingTest1EE.crt
4.3.2	-	fail	NameOrderingCACert.crt NameOrderCACRL.crl InvalidNameChainingOrderTest2EE.crt
4.3.3	-	pass	GoodCACert.crt GoodCACRL.crl ValidNameChainingWhitespaceTest3EE.crt
4.3.4	-	pass	GoodCACert.crt GoodCACRL.crl ValidNameChainingWhitespaceTest4EE.crt
4.3.5	-	pass	GoodCACert.crt GoodCACRL.crl ValidNameChainingCapitalizationTest5EE.crt
4.3.6	-	pass	UIDCACert.crt UIDCACRL.crl ValidNameUIDsTest6EE.crt
4.3.7	-	pass	RFC3280MandatoryAttributeTypesCACert.crt RFC3280MandatoryAttributeTypesCACRL.crl ValidRFC3280MandatoryAttributeTypesTest7EE.crt
4.3.8	-	pass	RFC3280OptionalAttributeTypesCACert.crt RFC3280OptionalAttributeTypesCACRL.crl ValidRFC3280OptionalAttributeTypesTest8EE.crt
4.3.9	-	pass	UTF8StringEncodedNamesCACert.crt UTF8StringEncodedNamesCACRL.crl ValidUTF8StringEncodedNamesTest9EE.crt
4.3.10	-	pass	RolloverfromPrintableStringtoUTF8StringCACert.crt RolloverfromPrintableStringtoUTF8StringCACRL.crl ValidRolloverfromPrintableStringtoUTF8StringTest10EE.crt
4.3.11	-	pass	UTF8StringCaseInsensitiveMatchCACert.crt UTF8StringCaseInsensitiveMatchCACRL.crl ValidUTF8StringCaseInsensitiveMatchTest11EE.crt
4.4.1	-	fail	NoCRLCACert.crt InvalidMissingCRLTest1EE.crt
4.4.2	-	fail	GoodCACert.crt GoodCACRL.crl RevokedsubCACert.crt RevokedsubCACRL.crl InvalidRevokedCATest2EE.crt
4.4.3	-	fail	GoodCACert.crt GoodCACRL.crl InvalidRevokedEETest3EE.crt
4.4.4	-	fail	BadCRLSignatureCACert.crt BadCRLSignatureCACRL.crl InvalidBadCRLSignatureTest4EE.crt
4.4.5	-	fail	BadCRLIssuerNameCACert.crt BadCRLIssuerNameCACRL.crl InvalidBadCRLIssuerNameTest5EE.crt
4.4.6	-	fail	WrongCRLCACert.crt WrongCRLCACRL.crl InvalidWrongCRLTest6EE.crt
4.4.7	-	pass	TwoCRLsCACert.crt TwoCRLsCAGoodCRL.crl TwoCRLsCABadCRL.crl ValidTwoCRLsTest7EE.crt
4.4.8	-	fail	UnknownCRLEntryExtensionCACert.crt UnknownCRLEntryExtensionCACRL.crl InvalidUnknownCRLEntryExtensionTest8EE.crt
4.4.9	-	fail	UnknownCRLExtensionCACert.crt UnknownCRLExtensionCACRL.crl InvalidUnknownCRLExtensionTest9EE.crt
4.4.10	-	fail	UnknownCRLExtensionCACert.crt UnknownCRLExtensionCACRL.crl InvalidUnknownCRLExtensionTest10EE.crt
4.4.11	-	fail	OldCRLnextUpdateCACert.crt OldCRLnextUpdateCACRL.crl InvalidOldCRLnextUpdateTest11EE.crt
4.4.12	-	fail	pre2000CRLnextUpdateCACert.crt pre2000CRLnextUpdateCACRL.crl Invalidpre2000CRLnextUpdateTest12EE.crt
4.4.13	-	pass	GeneralizedTimeCRLnextUpdateCACert.crt GeneralizedTimeCRLnextUpdateCACRL.crl ValidGeneralizedTimeCRLnextUpdateTest13EE.crt
4.4.14	-	pass	NegativeSerialNumberCACert.crt NegativeSerialNumberCACRL.crl ValidNegativeSerialNumberTest14EE.crt
4.4.15	-	fail	NegativeSerialNumberCACert.crt NegativeSerialNumberCACRL.crl InvalidNegativeSerialNumberTest15EE.crt
4.4.16	-	pass	LongSerialNumberCACert.crt LongSerialNumberCACRL.crl ValidLongSerialNumberTest16EE.crt
4.4.17	-	pass	LongSerialNumberCACert.crt LongSerialNumberCACRL.crl ValidLongSerialNumberTest17EE.crt
4.4.18	-	fail	LongSerialNumberCACert.crt LongSerialNumberCACRL.crl InvalidLongSerialNumberTest18EE.crt
4.4.19	-	pass	SeparateCertificateandCRLKeysCertificateSigningCACert.crt SeparateCertificateandCRLKeysCRLSigningCert.crt SeparateCertificateandCRLKeysCRL.crl ValidSeparateCertificateandCRLKeysTest19EE.crt
4.4.20	-	fail	SeparateCertificateandCRLKeysCertificateSigningCACert.crt SeparateCertificateandCRLKeysCRLSigningCert.crt SeparateCertificateandCRLKeysCRL.crl InvalidSeparateCertificateandCRLKeysTest20EE.crt
4.4.21	-	fail	SeparateCertificateandCRLKeysCA2CertificateSigningCACert.crt SeparateCertificateandCRLKeysCA2CRLSigningCert.crt SeparateCertificateandCRLKeysCA2CRL.crl InvalidSeparateCertificateandCRLKeysTest21EE.crt
4.5.1	-	pass	BasicSelfIssuedNewKeyCACert.crt BasicSelfIssuedNewKeyCACRL.crl BasicSelfIssuedNewKeyOldWithNewCACert.crt ValidBasicSelfIssuedOldWithNewTest1EE.crt
4.5.2	-	fail	BasicSelfIssuedNewKeyCACert.crt BasicSelfIssuedNewKeyCACRL.crl BasicSelfIssuedNewKeyOldWithNewCACert.crt InvalidBasicSelfIssuedOldWithNewTest2EE.crt
4.5.3	-	pass	BasicSelfIssuedOldKeyCACert.crt BasicSelfIssuedOldKeySelfIssuedCertCRL.crl BasicSelfIssuedOldKeyNewWithOldCACert.crt BasicSelfIssuedOldKeyCACRL.crl ValidBasicSelfIssuedNewWithOldTest3EE.crt
4.5.4	-	pass	BasicSelfIssuedOldKeyCACert.crt BasicSelfIssuedOldKeySelfIssuedCertCRL.crl BasicSelfIssuedOldKeyNewWithOldCACert.crt BasicSelfIssuedOldKeyCACRL.crl ValidBasicSelfIssuedNewWithOldTest4EE.crt
4.5.5	-	fail	BasicSelfIssuedOldKeyCACert.crt BasicSelfIssuedOldKeySelfIssuedCertCRL.crl BasicSelfIssuedOldKeyNewWithOldCACert.crt BasicSelfIssuedOldKeyCACRL.crl InvalidBasicSelfIssuedNewWithOldTest5EE.crt
4.5.6	-	pass	BasicSelfIssuedCRLSigningKeyCACert.crt BasicSelfIssuedCRLSigningKeyCRLCertCRL.crl BasicSelfIssuedCRLSigningKeyCRLCert.crt BasicSelfIssuedCRLSigningKeyCACRL.crl ValidBasicSelfIssuedCRLSigningKeyTest6EE.crt
4.5.7	-	fail	BasicSelfIssuedCRLSigningKeyCACert.crt BasicSelfIssuedCRLSigningKeyCRLCertCRL.crl BasicSelfIssuedCRLSigningKeyCRLCert.crt BasicSelfIssuedCRLSigningKeyCACRL.crl InvalidBasicSelfIssuedCRLSigningKeyTest7EE.crt
4.5.8	-	fail	BasicSelfIssuedCRLSigningKeyCACert.crt BasicSelfIssuedCRLSigningKeyCRLCertCRL.crl BasicSelfIssuedCRLSigningKeyCRLCert.crt BasicSelfIssuedCRLSigningKeyCACRL.crl InvalidBasicSelfIssuedCRLSigningKeyTest8EE.crt
4.6.1	-	fail	MissingbasicConstraintsCACert.crt MissingbasicConstraintsCACRL.crl InvalidMissingbasicConstraintsTest1EE.crt
4.6.2	-	fail	basicConstraintsCriticalcAFalseCACert.crt basicConstraintsCriticalcAFalseCACRL.crl InvalidcAFalseTest2EE.crt
4.6.3	-	fail	basicConstraintsNotCriticalcAFalseCACert.crt basicConstraintsNotCriticalcAFalseCACRL.crl InvalidcAFalseTest3EE.crt
4.6.4	-	pass	basicConstraintsNotCriticalCACert.crt basicConstraintsNotCriticalCACRL.crl ValidbasicConstraintsNotCriticalTest4EE.crt
4.6.5	-	fail	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl pathLenConstraint0subCACert.crt pathLenConstraint0subCACRL.crl InvalidpathLenConstraintTest5EE.crt
4.6.6	-	fail	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl pathLenConstraint0subCACert.crt pathLenConstraint0subCACRL.crl InvalidpathLenConstraintTest6EE.crt
4.6.7	-	pass	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl ValidpathLenConstraintTest7EE.crt
4.6.8	-	pass	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl ValidpathLenConstraintTest8EE.crt
4.6.9	-	fail	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA0Cert.crt pathLenConstraint6subCA0CRL.crl pathLenConstraint6subsubCA00Cert.crt pathLenConstraint6subsubCA00CRL.crl InvalidpathLenConstraintTest9EE.crt
4.6.10	-	fail	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA0Cert.crt pathLenConstraint6subCA0CRL.crl pathLenConstraint6subsubCA00Cert.crt pathLenConstraint6subsubCA00CRL.crl InvalidpathLenConstraintTest10EE.crt
4.6.11	-	fail	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA1Cert.crt pathLenConstraint6subCA1CRL.crl pathLenConstraint6subsubCA11Cert.crt pathLenConstraint6subsubCA11CRL.crl pathLenConstraint6subsubsubCA11XCert.crt pathLenConstraint6subsubsubCA11XCRL.crl InvalidpathLenConstraintTest11EE.crt
4.6.12	-	fail	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA1Cert.crt pathLenConstraint6subCA1CRL.crl pathLenConstraint6subsubCA11Cert.crt pathLenConstraint6subsubCA11CRL.crl pathLenConstraint6subsubsubCA11XCert.crt pathLenConstraint6subsubsubCA11XCRL.crl InvalidpathLenConstraintTest12EE.crt
4.6.13	-	pass	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA4Cert.crt pathLenConstraint6subCA4CRL.crl pathLenConstraint6subsubCA41Cert.crt pathLenConstraint6subsubCA41CRL.crl pathLenConstraint6subsubsubCA41XCert.crt pathLenConstraint6subsubsubCA41XCRL.crl ValidpathLenConstraintTest13EE.crt
4.6.14	-	pass	pathLenConstraint6CACert.crt pathLenConstraint6CACRL.crl pathLenConstraint6subCA4Cert.crt pathLenConstraint6subCA4CRL.crl pathLenConstraint6subsubCA41Cert.crt pathLenConstraint6subsubCA41CRL.crl pathLenConstraint6subsubsubCA41XCert.crt pathLenConstraint6subsubsubCA41XCRL.crl ValidpathLenConstraintTest14EE.crt
4.6.15	-	pass	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl pathLenConstraint0SelfIssuedCACert.crt ValidSelfIssuedpathLenConstraintTest15EE.crt
4.6.16	-	fail	pathLenConstraint0CACert.crt pathLenConstraint0CACRL.crl pathLenConstraint0SelfIssuedCACert.crt pathLenConstraint0subCA2Cert.crt pathLenConstraint0subCA2CRL.crl InvalidSelfIssuedpathLenConstraintTest16EE.crt
4.6.17	-	pass	pathLenConstraint1CACert.crt pathLenConstraint1CACRL.crl pathLenConstraint1SelfIssuedCACert.crt pathLenConstraint1subCACert.crt pathLenConstraint1subCACRL.crl pathLenConstraint1SelfIssuedsubCACert.crt ValidSelfIssuedpathLenConstraintTest17EE.crt
4.7.1	-	fail	keyUsageCriticalkeyCertSignFalseCACert.crt keyUsageCriticalkeyCertSignFalseCACRL.crl InvalidkeyUsageCriticalkeyCertSignFalseTest1EE.crt
4.7.2	-	fail	keyUsageNotCriticalkeyCertSignFalseCACert.crt keyUsageNotCriticalkeyCertSignFalseCACRL.crl InvalidkeyUsageNotCriticalkeyCertSignFalseTest2EE.crt
4.7.3	-	pass	keyUsageNotCriticalCACert.crt keyUsageNotCriticalCACRL.crl ValidkeyUsageNotCriticalTest3EE.crt
4.7.4	-	fail	keyUsageCriticalcRLSignFalseCACert.crt keyUsageCriticalcRLSignFalseCACRL.crl InvalidkeyUsageCriticalcRLSignFalseTest4EE.crt
4.7.5	-	fail	keyUsageNotCriticalcRLSignFalseCACert.crt keyUsageNotCriticalcRLSignFalseCACRL.crl InvalidkeyUsageNotCriticalcRLSignFalseTest5EE.crt
4.8.1	-	pass	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.8.1	explicit	pass	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.8.1	explicit,p1	pass	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.8.1	explicit,p2	fail	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.8.1	explicit,p1+p2	pass	GoodCACert.crt GoodCACRL.crl ValidCertificatePathTest1EE.crt
4.8.2	-	pass	NoPoliciesCACert.crt NoPoliciesCACRL.crl AllCertificatesNoPoliciesTest2EE.crt
4.8.2	explicit	fail	NoPoliciesCACert.crt NoPoliciesCACRL.crl AllCertificatesNoPoliciesTest2EE.crt
4.8.3	-	pass	GoodCACert.crt GoodCACRL.crl PoliciesP2subCACert.crt PoliciesP2subCACRL.crl DifferentPoliciesTest3EE.crt
4.8.3	explicit	fail	GoodCACert.crt GoodCACRL.crl PoliciesP2subCACert.crt PoliciesP2subCACRL.crl DifferentPoliciesTest3EE.crt
4.8.3	explicit,p1+p2	fail	GoodCACert.crt GoodCACRL.crl PoliciesP2subCACert.crt PoliciesP2subCACRL.crl DifferentPoliciesTest3EE.crt
4.8.4	-	not_valid	GoodCACert.crt GoodCACRL.crl GoodsubCACert.crt GoodsubCACRL.crl DifferentPoliciesTest4EE.crt
4.8.5	-	not_valid	GoodCACert.crt GoodCACRL.crl PoliciesP2subCA2Cert.crt PoliciesP2subCA2CRL.crl DifferentPoliciesTest5EE.crt
4.8.6	-	not_valid	PoliciesP1234CACert.crt PoliciesP1234CACRL.crl PoliciesP1234subCAP123Cert.crt PoliciesP1234subCAP123CRL.crl PoliciesP1234subsubCAP123P12Cert.crt PoliciesP1234subsubCAP123P12CRL.crl OverlappingPoliciesTest6EE.crt
4.8.7	-	not_valid	PoliciesP123CACert.crt PoliciesP123CACRL.crl PoliciesP123subCAP12Cert.crt PoliciesP123subCAP12CRL.crl PoliciesP123subsubCAP12P1Cert.crt PoliciesP123subsubCAP12P1CRL.crl DifferentPoliciesTest7EE.crt
4.8.8	-	not_valid	PoliciesP12CACert.crt PoliciesP12CACRL.crl PoliciesP12subCAP1Cert.crt PoliciesP12subCAP1CRL.crl PoliciesP12subsubCAP1P2Cert.crt PoliciesP12subsubCAP1P2CRL.crl DifferentPoliciesTest8EE.crt
4.8.9	-	not_valid	PoliciesP123CACert.crt PoliciesP123CACRL.crl PoliciesP123subCAP12Cert.crt PoliciesP123subCAP12CRL.crl PoliciesP123subsubCAP12P2Cert.crt PoliciesP123subsubCAP2P2CRL.crl PoliciesP123subsubsubCAP12P2P1Cert.crt PoliciesP123subsubsubCAP12P2P1CRL.crl DifferentPoliciesTest9EE.crt
4.8.10	-	not_valid	PoliciesP12CACert.crt PoliciesP12CACRL.crl AllCertificatesSamePoliciesTest10EE.crt
4.8.11	-	not_valid	anyPolicyCACert.crt anyPolicyCACRL.crl AllCertificatesanyPolicyTest11EE.crt
4.8.12	-	not_valid	PoliciesP3CACert.crt PoliciesP3CACRL.crl DifferentPoliciesTest12EE.crt
4.8.13	-	not_valid	PoliciesP123CACert.crt PoliciesP123CACRL.crl AllCertificatesSamePoliciesTest13EE.crt
4.8.14	-	not_valid	anyPolicyCACert.crt anyPolicyCACRL.crl AnyPolicyTest14EE.crt
4.8.15	-	pass	UserNoticeQualifierTest15EE.crt
4.8.15	explicit	pass	UserNoticeQualifierTest15EE.crt
4.8.15	explicit,p2	fail	UserNoticeQualifierTest15EE.crt
4.8.16	-	pass	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest16EE.crt
4.8.16	explicit	pass	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest16EE.crt
4.8.16	explicit,p2	fail	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest16EE.crt
4.8.17	-	pass	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest17EE.crt
4.8.17	explicit	pass	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest17EE.crt
4.8.17	explicit,p2	fail	GoodCACert.crt GoodCACRL.crl UserNoticeQualifierTest17EE.crt
4.8.18	-	not_valid	PoliciesP12CACert.crt PoliciesP12CACRL.crl UserNoticeQualifierTest18EE.crt
4.8.19	-	pass	UserNoticeQualifierTest19EE.crt
4.8.19	explicit	pass	UserNoticeQualifierTest19EE.crt
4.8.19	explicit,p2	fail	UserNoticeQualifierTest19EE.crt
4.8.20	-	pass	GoodCACert.crt GoodCACRL.crl CPSPointerQualifierTest20EE.crt
4.8.20	explicit	pass	GoodCACert.crt GoodCACRL.crl CPSPointerQualifierTest20EE.crt
4.8.20	explicit,p2	fail	GoodCACert.crt GoodCACRL.crl CPSPointerQualifierTest20EE.crt
4.9.1	-	unsupported	requireExplicitPolicy10CACert.crt requireExplicitPolicy10CACRL.crl requireExplicitPolicy10subCACert.crt requireExplicitPolicy10subCACRL.crl requireExplicitPolicy10subsubCACert.crt requireExplicitPolicy10subsubCACRL.crl requireExplicitPolicy10subsubsubCACert.crt requireExplicitPolicy10subsubsubCACRL.crl ValidrequireExplicitPolicyTest1EE.crt
4.9.2	-	unsupported	requireExplicitPolicy5CACert.crt requireExplicitPolicy5CACRL.crl requireExplicitPolicy5subCACert.crt requireExplicitPolicy5subCACRL.crl requireExplicitPolicy5subsubCACert.crt requireExplicitPolicy5subsubCACRL.crl requireExplicitPolicy5subsubsubCACert.crt requireExplicitPolicy5subsubsubCACRL.crl ValidrequireExplicitPolicyTest2EE.crt
4.9.3	-	not_valid	requireExplicitPolicy4CACert.crt requireExplicitPolicy4CACRL.crl requireExplicitPolicy4subCACert.crt requireExplicitPolicy4subCACRL.crl requireExplicitPolicy4subsubCACert.crt requireExplicitPolicy4subsubCACRL.crl requireExplicitPolicy4subsubsubCACert.crt requireExplicitPolicy4subsubsubCACRL.crl InvalidrequireExplicitPolicyTest3EE.crt
4.9.4	-	unsupported	requireExplicitPolicy0CACert.crt requireExplicitPolicy0CACRL.crl requireExplicitPolicy0subCACert.crt requireExplicitPolicy0subCACRL.crl requireExplicitPolicy0subsubCACert.crt requireExplicitPolicy0subsubCACRL.crl requireExplicitPolicy0subsubsubCACert.crt requireExplicitPolicy0subsubsubCACRL.crl ValidrequireExplicitPolicyTest4EE.crt
4.9.5	-	not_valid	requireExplicitPolicy7CACert.crt requireExplicitPolicy7CACRL.crl requireExplicitPolicy7subCARE2Cert.crt requireExplicitPolicy7subCARE2CRL.crl requireExplicitPolicy7subsubCARE2RE4Cert.crt requireExplicitPolicy7subsubCARE2RE4CRL.crl requireExplicitPolicy7subsubsubCARE2RE4Cert.crt requireExplicitPolicy7subsubsubCARE2RE4CRL.crl InvalidrequireExplicitPolicyTest5EE.crt
4.9.6	-	unsupported	requireExplicitPolicy2CACert.crt requireExplicitPolicy2CACRL.crl requireExplicitPolicy2SelfIssuedCACert.crt ValidSelfIssuedrequireExplicitPolicyTest6EE.crt
4.9.7	-	not_valid	requireExplicitPolicy2CACert.crt requireExplicitPolicy2CACRL.crl requireExplicitPolicy2SelfIssuedCACert.crt requireExplicitPolicy2subCACert.crt requireExplicitPolicy2subCACRL.crl InvalidSelfIssuedrequireExplicitPolicyTest7EE.crt
4.9.8	-	not_valid	requireExplicitPolicy2CACert.crt requireExplicitPolicy2CACRL.crl requireExplicitPolicy2SelfIssuedCACert.crt requireExplicitPolicy2subCACert.crt requireExplicitPolicy2subCACRL.crl requireExplicitPolicy2SelfIssuedsubCACert.crt InvalidSelfIssuedrequireExplicitPolicyTest8EE.crt
4.10.1	-	unsupported	Mapping1to2CACert.crt Mapping1to2CACRL.crl ValidPolicyMappingTest1EE.crt
4.10.2	-	not_valid	Mapping1to2CACert.crt Mapping1to2CACRL.crl InvalidPolicyMappingTest2EE.crt
4.10.3	-	unsupported	P12Mapping1to3CACert.crt P12Mapping1to3CACRL.crl P12Mapping1to3subCACert.crt P12Mapping1to3subCACRL.crl P12Mapping1to3subsubCACert.crt P12Mapping1to3subsubCACRL.crl ValidPolicyMappingTest3EE.crt
4.10.4	-	not_valid	P12Mapping1to3CACert.crt P12Mapping1to3CACRL.crl P12Mapping1to3subCACert.crt P12Mapping1to3subCACRL.crl P12Mapping1to3subsubCACert.crt P12Mapping1to3subsubCACRL.crl InvalidPolicyMappingTest4EE.crt
4.10.5	-	unsupported	P1Mapping1to234CACert.crt P1Mapping1to234CACRL.crl P1Mapping1to234subCACert.crt P1Mapping1to234subCACRL.crl ValidPolicyMappingTest5EE.crt
4.10.6	-	unsupported	P1Mapping1to234CACert.crt P1Mapping1to234CACRL.crl P1Mapping1to234subCACert.crt P1Mapping1to234subCACRL.crl ValidPolicyMappingTest6EE.crt
4.10.7	-	not_valid	MappingFromanyPolicyCACert.crt MappingFromanyPolicyCACRL.crl InvalidMappingFromanyPolicyTest7EE.crt
4.10.8	-	not_valid	MappingToanyPolicyCACert.crt MappingToanyPolicyCACRL.crl InvalidMappingToanyPolicyTest8EE.crt
4.10.9	-	unsupported	PanyPolicyMapping1to2CACert.crt PanyPolicyMapping1to2CACRL.crl ValidPolicyMappingTest9EE.crt
4.10.10	-	not_valid	GoodCACert.crt GoodCACRL.crl GoodsubCAPanyPolicyMapping1to2CACert.crt GoodsubCAPanyPolicyMapping1to2CACRL.crl InvalidPolicyMappingTest10EE.crt
4.10.11	-	unsupported	GoodCACert.crt GoodCACRL.crl GoodsubCAPanyPolicyMapping1to2CACert.crt GoodsubCAPanyPolicyMapping1to2CACRL.crl ValidPolicyMappingTest11EE.crt
4.10.12	-	unsupported	P12Mapping1to3CACert.crt P12Mapping1to3CACRL.crl ValidPolicyMappingTest12EE.crt
4.10.13	-	unsupported	P1anyPolicyMapping1to2CACert.crt P1anyPolicyMapping1to2CACRL.crl ValidPolicyMappingTest13EE.crt
4.10.14	-	unsupported	P1anyPolicyMapping1to2CACert.crt P1anyPolicyMapping1to2CACRL.crl ValidPolicyMappingTest14EE.crt
4.11.1	-	not_valid	inhibitPolicyMapping0CACert.crt inhibitPolicyMapping0CACRL.crl inhibitPolicyMapping0subCACert.crt inhibitPolicyMapping0subCACRL.crl InvalidinhibitPolicyMappingTest1EE.crt
4.11.2	-	unsupported	inhibitPolicyMapping1P12CACert.crt inhibitPolicyMapping1P12CACRL.crl inhibitPolicyMapping1P12subCACert.crt inhibitPolicyMapping1P12subCACRL.crl ValidinhibitPolicyMappingTest2EE.crt
4.11.3	-	not_valid	inhibitPolicyMapping1P12CACert.crt inhibitPolicyMapping1P12CACRL.crl inhibitPolicyMapping1P12subCACert.crt inhibitPolicyMapping1P12subCACRL.crl inhibitPolicyMapping1P12subsubCACert.crt inhibitPolicyMapping1P12subsubCACRL.crl InvalidinhibitPolicyMappingTest3EE.crt
4.11.4	-	unsupported	inhibitPolicyMapping1P12CACert.crt inhibitPolicyMapping1P12CACRL.crl inhibitPolicyMapping1P12subCACert.crt inhibitPolicyMapping1P12subCACRL.crl inhibitPolicyMapping1P12subsubCACert.crt inhibitPolicyMapping1P12subsubCACRL.crl ValidinhibitPolicyMappingTest4EE.crt
4.11.5	-	not_valid	inhibitPolicyMapping5CACert.crt inhibitPolicyMapping5CACRL.crl inhibitPolicyMapping5subCACert.crt inhibitPolicyMapping5subCACRL.crl inhibitPolicyMapping5subsubCACert.crt inhibitPolicyMapping5subsubCACRL.crl inhibitPolicyMapping5subsubsubCACert.crt inhibitPolicyMapping5subsubsubCACRL.crl InvalidinhibitPolicyMappingTest5EE.crt
4.11.6	-	not_valid	inhibitPolicyMapping1P12CACert.crt inhibitPolicyMapping1P12CACRL.crl inhibitPolicyMapping1P12subCAIPM5Cert.crt inhibitPolicyMapping1P12subCAIPM5CRL.crl inhibitPolicyMapping1P12subsubCAIPM5Cert.crt inhibitPolicyMapping1P12subsubCAIPM5CRL.crl InvalidinhibitPolicyMappingTest6EE.crt
4.11.7	-	unsupported	inhibitPolicyMapping1P1CACert.crt inhibitPolicyMapping1P1CACRL.crl inhibitPolicyMapping1P1SelfIssuedCACert.crt inhibitPolicyMapping1P1subCACert.crt inhibitPolicyMapping1P1subCACRL.crl ValidSelfIssuedinhibitPolicyMappingTest7EE.crt
4.11.8	-	not_valid	inhibitPolicyMapping1P1CACert.crt inhibitPolicyMapping1P1CACRL.crl inhibitPolicyMapping1P1SelfIssuedCACert.crt inhibitPolicyMapping1P1subCACert.crt inhibitPolicyMapping1P1subCACRL.crl inhibitPolicyMapping1P1subsubCACert.crt inhibitPolicyMapping1P1subsubCACRL.crl InvalidSelfIssuedinhibitPolicyMappingTest8EE.crt
4.11.9	-	not_valid	inhibitPolicyMapping1P1CACert.crt inhibitPolicyMapping1P1CACRL.crl inhibitPolicyMapping1P1SelfIssuedCACert.crt inhibitPolicyMapping1P1subCACert.crt inhibitPolicyMapping1P1subCACRL.crl inhibitPolicyMapping1P1subsubCACert.crt inhibitPolicyMapping1P1subsubCACRL.crl InvalidSelfIssuedinhibitPolicyMappingTest9EE.crt
4.11.10	-	not_valid	inhibitPolicyMapping1P1CACert.crt inhibitPolicyMapping1P1CACRL.crl inhibitPolicyMapping1P1SelfIssuedCACert.crt inhibitPolicyMapping1P1subCACert.crt inhibitPolicyMapping1P1subCACRL.crl inhibitPolicyMapping1P1SelfIssuedsubCACert.crt InvalidSelfIssuedinhibitPolicyMappingTest10EE.crt
4.11.11	-	not_valid	inhibitPolicyMapping1P1CACert.crt inhibitPolicyMapping1P1CACRL.crl inhibitPolicyMapping1P1SelfIssuedCACert.crt inhibitPolicyMapping1P1subCACert.crt inhibitPolicyMapping1P1subCACRL.crl inhibitPolicyMapping1P1SelfIssuedsubCACert.crt InvalidSelfIssuedinhibitPolicyMappingTest11EE.crt
4.12.1	-	not_valid	inhibitAnyPolicy0CACert.crt inhibitAnyPolicy0CACRL.crl InvalidinhibitAnyPolicyTest1EE.crt
4.12.2	-	unsupported	inhibitAnyPolicy0CACert.crt inhibitAnyPolicy0CACRL.crl ValidinhibitAnyPolicyTest2EE.crt
4.12.3	-	not_valid	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1subCA1Cert.crt inhibitAnyPolicy1subCA1CRL.crl inhibitAnyPolicyTest3EE.crt
4.12.4	-	not_valid	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1subCA1Cert.crt inhibitAnyPolicy1subCA1CRL.crl InvalidinhibitAnyPolicyTest4EE.crt
4.12.5	-	not_valid	inhibitAnyPolicy5CACert.crt inhibitAnyPolicy5CACRL.crl inhibitAnyPolicy5subCACert.crt inhibitAnyPolicy5subCACRL.crl inhibitAnyPolicy5subsubCACert.crt inhibitAnyPolicy5subsubCACRL.crl InvalidinhibitAnyPolicyTest5EE.crt
4.12.6	-	not_valid	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1subCAIAP5Cert.crt inhibitAnyPolicy1subCAIAP5CRL.crl InvalidinhibitAnyPolicyTest6EE.crt
4.12.7	-	unsupported	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1SelfIssuedCACert.crt inhibitAnyPolicy1subCA2Cert.crt inhibitAnyPolicy1subCA2CRL.crl ValidSelfIssuedinhibitAnyPolicyTest7EE.crt
4.12.8	-	not_valid	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1SelfIssuedCACert.crt inhibitAnyPolicy1subCA2Cert.crt inhibitAnyPolicy1subCA2CRL.crl inhibitAnyPolicy1subsubCA2Cert.crt inhibitAnyPolicy1subsubCA2CRL.crl InvalidSelfIssuedinhibitAnyPolicyTest8EE.crt
4.12.9	-	unsupported	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1SelfIssuedCACert.crt inhibitAnyPolicy1subCA2Cert.crt inhibitAnyPolicy1subCA2CRL.crl inhibitAnyPolicy1SelfIssuedsubCA2Cert.crt ValidSelfIssuedinhibitAnyPolicyTest9EE.crt
4.12.10	-	not_valid	inhibitAnyPolicy1CACert.crt inhibitAnyPolicy1CACRL.crl inhibitAnyPolicy1SelfIssuedCACert.crt inhibitAnyPolicy1subCA2Cert.crt inhibitAnyPolicy1subCA2CRL.crl InvalidSelfIssuedinhibitAnyPolicyTest10EE.crt
4.13.1	-	pass	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl ValidDNnameConstraintsTest1EE.crt
4.13.2	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl InvalidDNnameConstraintsTest2EE.crt
4.13.3	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl InvalidDNnameConstraintsTest3EE.crt
4.13.4	-	pass	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl ValidDNnameConstraintsTest4EE.crt
4.13.5	-	pass	nameConstraintsDN2CACert.crt nameConstraintsDN2CACRL.crl ValidDNnameConstraintsTest5EE.crt
4.13.6	-	pass	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl ValidDNnameConstraintsTest6EE.crt
4.13.7	-	fail	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl InvalidDNnameConstraintsTest7EE.crt
4.13.8	-	fail	nameConstraintsDN4CACert.crt nameConstraintsDN4CACRL.crl InvalidDNnameConstraintsTest8EE.crt
4.13.9	-	fail	nameConstraintsDN4CACert.crt nameConstraintsDN4CACRL.crl InvalidDNnameConstraintsTest9EE.crt
4.13.10	-	fail	nameConstraintsDN5CACert.crt nameConstraintsDN5CACRL.crl InvalidDNnameConstraintsTest10EE.crt
4.13.11	-	pass	nameConstraintsDN5CACert.crt nameConstraintsDN5CACRL.crl ValidDNnameConstraintsTest11EE.crt
4.13.12	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA1Cert.crt nameConstraintsDN1subCA1CRL.crl InvalidDNnameConstraintsTest12EE.crt
4.13.13	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA2Cert.crt nameConstraintsDN1subCA2CRL.crl InvalidDNnameConstraintsTest13EE.crt
4.13.14	-	pass	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA2Cert.crt nameConstraintsDN1subCA2CRL.crl ValidDNnameConstraintsTest14EE.crt
4.13.15	-	fail	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl nameConstraintsDN3subCA1Cert.crt nameConstraintsDN3subCA1CRL.crl InvalidDNnameConstraintsTest15EE.crt
4.13.16	-	fail	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl nameConstraintsDN3subCA1Cert.crt nameConstraintsDN3subCA1CRL.crl InvalidDNnameConstraintsTest16EE.crt
4.13.17	-	fail	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl nameConstraintsDN3subCA2Cert.crt nameConstraintsDN3subCA2CRL.crl InvalidDNnameConstraintsTest17EE.crt
4.13.18	-	pass	nameConstraintsDN3CACert.crt nameConstraintsDN3CACRL.crl nameConstraintsDN3subCA2Cert.crt nameConstraintsDN3subCA2CRL.crl ValidDNnameConstraintsTest18EE.crt
4.13.19	-	pass	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1SelfIssuedCACert.crt ValidDNnameConstraintsTest19EE.crt
4.13.20	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl InvalidDNnameConstraintsTest20EE.crt
4.13.21	-	pass	nameConstraintsRFC822CA1Cert.crt nameConstraintsRFC822CA1CRL.crl ValidRFC822nameConstraintsTest21EE.crt
4.13.22	-	fail	nameConstraintsRFC822CA1Cert.crt nameConstraintsRFC822CA1CRL.crl InvalidRFC822nameConstraintsTest22EE.crt
4.13.23	-	pass	nameConstraintsRFC822CA2Cert.crt nameConstraintsRFC822CA2CRL.crl ValidRFC822nameConstraintsTest23EE.crt
4.13.24	-	fail	nameConstraintsRFC822CA2Cert.crt nameConstraintsRFC822CA2CRL.crl InvalidRFC822nameConstraintsTest24EE.crt
4.13.25	-	pass	nameConstraintsRFC822CA3Cert.crt nameConstraintsRFC822CA3CRL.crl ValidRFC822nameConstraintsTest25EE.crt
4.13.26	-	fail	nameConstraintsRFC822CA3Cert.crt nameConstraintsRFC822CA3CRL.crl InvalidRFC822nameConstraintsTest26EE.crt
4.13.27	-	pass	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA3Cert.crt nameConstraintsDN1subCA3CRL.crl ValidDNandRFC822nameConstraintsTest27EE.crt
4.13.28	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA3Cert.crt nameConstraintsDN1subCA3CRL.crl InvalidDNandRFC822nameConstraintsTest28EE.crt
4.13.29	-	fail	nameConstraintsDN1CACert.crt nameConstraintsDN1CACRL.crl nameConstraintsDN1subCA3Cert.crt nameConstraintsDN1subCA3CRL.crl InvalidDNandRFC822nameConstraintsTest29EE.crt
4.13.30	-	pass	nameConstraintsDNS1CACert.crt nameConstraintsDNS1CACRL.crl ValidDNSnameConstraintsTest30EE.crt
4.13.31	-	fail	nameConstraintsDNS1CACert.crt nameConstraintsDNS1CACRL.crl InvalidDNSnameConstraintsTest31EE.crt
4.13.32	-	pass	nameConstraintsDNS2CACert.crt nameConstraintsDNS2CACRL.crl ValidDNSnameConstraintsTest32EE.crt
4.13.33	-	fail	nameConstraintsDNS2CACert.crt nameConstraintsDNS2CACRL.crl InvalidDNSnameConstraintsTest33EE.crt
4.13.34	-	pass	nameConstraintsURI1CACert.crt nameConstraintsURI1CACRL.crl ValidURInameConstraintsTest34EE.crt
4.13.35	-	fail	nameConstraintsURI1CACert.crt nameConstraintsURI1CACRL.crl InvalidURInameConstraintsTest35EE.crt
4.13.36	-	pass	nameConstraintsURI2CACert.crt nameConstraintsURI2CACRL.crl ValidURInameConstraintsTest36EE.crt
4.13.37	-	fail	nameConstraintsURI2CACert.crt nameConstraintsURI2CACRL.crl InvalidURInameConstraintsTest37EE.crt
4.13.38	-	fail	nameConstraintsDNS1CACert.crt nameConstraintsDNS1CACRL.crl InvalidDNSnameConstraintsTest38EE.crt
4.14.1	-	pass	distributionPoint1CACert.crt distributionPoint1CACRL.crl ValiddistributionPointTest1EE.crt
4.14.2	-	fail	distributionPoint1CACert.crt distributionPoint1CACRL.crl InvaliddistributionPointTest2EE.crt
4.14.3	-	fail	distributionPoint1CACert.crt distributionPoint1CACRL.crl InvaliddistributionPointTest3EE.crt
4.14.4	-	unsupported	distributionPoint1CACert.crt distributionPoint1CACRL.crl ValiddistributionPointTest4EE.crt
4.14.5	-	unsupported	distributionPoint2CACert.crt distributionPoint2CACRL.crl ValiddistributionPointTest5EE.crt
4.14.6	-	not_valid	distributionPoint2CACert.crt distributionPoint2CACRL.crl InvaliddistributionPointTest6EE.crt
4.14.7	-	unsupported	distributionPoint2CACert.crt distributionPoint2CACRL.crl ValiddistributionPointTest7EE.crt
4.14.8	-	not_valid	distributionPoint2CACert.crt distributionPoint2CACRL.crl InvaliddistributionPointTest8EE.crt
4.14.9	-	not_valid	distributionPoint2CACert.crt distributionPoint2CACRL.crl InvaliddistributionPointTest9EE.crt
4.14.10	-	pass	NoissuingDistributionPointCACert.crt NoissuingDistributionPointCACRL.crl ValidNoissuingDistributionPointTest10EE.crt
4.14.11	-	fail	onlyContainsUserCertsCACert.crt onlyContainsUserCertsCACRL.crl InvalidonlyContainsUserCertsTest11EE.crt
4.14.12	-	fail	onlyContainsCACertsCACert.crt onlyContainsCACertsCACRL.crl InvalidonlyContainsCACertsTest12EE.crt
4.14.13	-	pass	onlyContainsCACertsCACert.crt onlyContainsCACertsCACRL.crl ValidonlyContainsCACertsTest13EE.crt
4.14.14	-	not_valid	onlyContainsAttributeCertsCACert.crt onlyContainsAttributeCertsCACRL.crl InvalidonlyContainsAttributeCertsTest14EE.crt
4.14.15	-	not_valid	onlySomeReasonsCA1Cert.crt onlySomeReasonsCA1compromiseCRL.crl onlySomeReasonsCA1otherreasonsCRL.crl InvalidonlySomeReasonsTest15EE.crt
4.14.16	-	not_valid	onlySomeReasonsCA1Cert.crt onlySomeReasonsCA1compromiseCRL.crl onlySomeReasonsCA1otherreasonsCRL.crl InvalidonlySomeReasonsTest16EE.crt
4.14.17	-	not_valid	onlySomeReasonsCA2Cert.crt onlySomeReasonsCA2CRL1.crl onlySomeReasonsCA2CRL2.crl InvalidonlySomeReasonsTest17EE.crt
4.14.18	-	unsupported	onlySomeReasonsCA3Cert.crt onlySomeReasonsCA3compromiseCRL.crl onlySomeReasonsCA3otherreasonsCRL.crl ValidonlySomeReasonsTest18EE.crt
4.14.19	-	unsupported	onlySomeReasonsCA4Cert.crt onlySomeReasonsCA4compromiseCRL.crl onlySomeReasonsCA4otherreasonsCRL.crl ValidonlySomeReasonsTest19EE.crt
4.14.20	-	not_valid	onlySomeReasonsCA4Cert.crt onlySomeReasonsCA4compromiseCRL.crl onlySomeReasonsCA4otherreasonsCRL.crl InvalidonlySomeReasonsTest20EE.crt
4.14.21	-	not_valid	onlySomeReasonsCA4Cert.crt onlySomeReasonsCA4compromiseCRL.crl onlySomeReasonsCA4otherreasonsCRL.crl InvalidonlySomeReasonsTest21EE.crt
4.14.22	-	unsupported	indirectCRLCA1Cert.crt indirectCRLCA1CRL.crl ValidIDPwithindirectCRLTest22EE.crt
4.14.23	-	not_valid	indirectCRLCA1Cert.crt indirectCRLCA1CRL.crl InvalidIDPwithindirectCRLTest23EE.crt
4.14.24	-	unsupported	indirectCRLCA2Cert.crt indirectCRLCA1Cert.crt indirectCRLCA1CRL.crl ValidIDPwithindirectCRLTest24EE.crt
4.14.25	-	unsupported	indirectCRLCA2Cert.crt indirectCRLCA1Cert.crt indirectCRLCA1CRL.crl ValidIDPwithindirectCRLTest25EE.crt
4.14.26	-	not_valid	indirectCRLCA2Cert.crt indirectCRLCA1Cert.crt indirectCRLCA1CRL.crl InvalidIDPwithindirectCRLTest26EE.crt
4.14.27	-	not_valid	indirectCRLCA2Cert.crt GoodCACert.crt GoodCACRL.crl InvalidcRLIssuerTest27EE.crt
4.14.28	-	unsupported	indirectCRLCA3Cert.crt indirectCRLCA3CRL.crl indirectCRLCA3cRLIssuerCert.crt indirectCRLCA3cRLIssuerCRL.crl ValidcRLIssuerTest28EE.crt
4.14.29	-	unsupported	indirectCRLCA3Cert.crt indirectCRLCA3CRL.crl indirectCRLCA3cRLIssuerCert.crt indirectCRLCA3cRLIssuerCRL.crl ValidcRLIssuerTest29EE.crt
4.14.30	-	unsupported	indirectCRLCA4Cert.crt indirectCRLCA4cRLIssuerCert.crt indirectCRLCA4cRLIssuerCRL.crl ValidcRLIssuerTest30EE.crt
4.14.31	-	not_valid	indirectCRLCA5Cert.crt indirectCRLCA5CRL.crl indirectCRLCA6Cert.crt InvalidcRLIssuerTest31EE.crt
4.14.32	-	not_valid	indirectCRLCA5Cert.crt indirectCRLCA5CRL.crl indirectCRLCA6Cert.crt InvalidcRLIssuerTest32EE.crt
4.14.33	-	unsupported	indirectCRLCA5Cert.crt indirectCRLCA5CRL.crl indirectCRLCA6Cert.crt ValidcRLIssuerTest33EE.crt
4.14.34	-	not_valid	indirectCRLCA5Cert.crt indirectCRLCA5CRL.crl InvalidcRLIssuerTest34EE.crt
4.14.35	-	not_valid	indirectCRLCA5Cert.crt indirectCRLCA5CRL.crl InvalidcRLIssuerTest35EE.crt
4.15.1	-	not_valid	deltaCRLIndicatorNoBaseCACert.crt deltaCRLIndicatorNoBaseCACRL.crl InvaliddeltaCRLIndicatorNoBaseTest1EE.crt
4.15.2	-	unsupported	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl ValiddeltaCRLTest2EE.crt
4.15.3	-	not_valid	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl InvaliddeltaCRLTest3EE.crt
4.15.4	-	not_valid	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl InvaliddeltaCRLTest4EE.crt
4.15.5	-	unsupported	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl ValiddeltaCRLTest5EE.crt
4.15.6	-	not_valid	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl InvaliddeltaCRLTest6EE.crt
4.15.7	-	unsupported	deltaCRLCA1Cert.crt deltaCRLCA1CRL.crl deltaCRLCA1deltaCRL.crl ValiddeltaCRLTest7EE.crt
4.15.8	-	unsupported	deltaCRLCA2Cert.crt deltaCRLCA2CRL.crl deltaCRLCA2deltaCRL.crl ValiddeltaCRLTest8EE.crt
4.15.9	-	not_valid	deltaCRLCA2Cert.crt deltaCRLCA2CRL.crl deltaCRLCA2deltaCRL.crl InvaliddeltaCRLTest9EE.crt
4.15.10	-	not_valid	deltaCRLCA3Cert.crt deltaCRLCA3CRL.crl deltaCRLCA3deltaCRL.crl InvaliddeltaCRLTest10EE.crt
4.16.1	-	pass	ValidUnknownNotCriticalCertificateExtensionTest1EE.crt
4.16.2	-	fail	InvalidUnknownCriticalCertificateExtensionTest2EE.crt
```
