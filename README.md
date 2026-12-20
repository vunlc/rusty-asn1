# Rusty ASN.1

A desktop workbench for viewing, editing and converting ASN.1 (BER/DER) data, written in Rust with egui.

![The certificate tree with the hex view and details pane](app/tests/snapshots/tree_certificate.png)

The design deck for the interface is in [`docs/design/ui-ux/`](docs/design/ui-ux/README.md).

## Features

### Milestone 1: the ASN.1 workbench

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

### Milestone 2: certificates and validation

**Certificate view**
- A tab holding certificates, CRLs or certificate requests gets a third view, after Structure and Input text. It shows the subject and issuer, validity, public key, signature, fingerprints and every extension in plain language, and Open in ASN.1 workbench jumps to the matching element in the tree.
- Files with several items (a PEM bundle, a PKCS#7 `.p7b` file) show a list on the left. Certificates, CRLs and requests (CSR) are supported; PKCS#12 files are recognised but not opened yet.
- An item that can't be read is never skipped in silence: the Certificate view, the Certificates screen and the Validate screen say which file it is in and why.
- The validity line says when a certificate expires ("Expires in 120 days"), when it expired, or when it becomes valid. It is about the dates only: whether a certificate can be trusted is what the Validate screen answers.

**Certificates screen**
- Every certificate in every open file in one list, without duplicates, with its role (root, intermediate, end-entity). Choosing one shows its details, and it can be sent to the Validate screen.

**Validate screen**
- Pick a certificate (open a file, drop one on the window, or choose from your open documents), then the purpose (TLS server, TLS client, code signing, email, or any), a host name for TLS, the time to check at (now or a date), and what to trust: your operating system's trust store, an anchor file you choose, or both.
- The chain is built from the file, your other open documents and, if you ask, fetched certificates. Each certificate gets a card with its role and status (trusted, expired, revoked and so on), and the checks run on it are listed beside the chain: validity, signature, basic constraints, key usage, name constraints, host name, policies and revocation.
- An untrusted root can be trusted for the current session only with Trust this root. Nothing is saved. It isn't offered for a root whose own signature doesn't verify.
- The result is one of Valid, Validation failed or Can't be fully checked, and can be exported as a plain-text report. Can't be fully checked is never shown as Valid. A result belongs to the inputs it was made from: when you change one, on any screen (open a CRL, edit or close a tab), the result is cleared and can't be exported until you validate again.
- Revocation is checked on a best-effort basis: CRLs in the file, in your other open documents or fetched, and fetched OCSP answers are used. A certificate that no CRL or OCSP answer covers gets "Not checked" on its Revocation line, which doesn't fail the chain, and the summary says revocation wasn't checked. An out-of-date or unusable CRL is a failure, and CRL features Rusty ASN.1 can't check make the result Can't be fully checked. The test suites run in a stricter mode, in which a missing CRL, or one without a next update date, is a failure; the app doesn't offer that mode yet.

**What the validator supports**

The validator fails closed: a case that should fail must fail or be reported as Can't be fully checked, and a supported feature must give the right answer. It is tested against the NIST PKITS suite and cross-checked against `openssl verify`.
- Supported: signatures, validity periods, basic constraints and path length, key usage and extended key usage, name constraints (DNS, email, URI, IP and directory names), certificate policies without mapping, and full CRLs. Of the partitioned CRL distribution points, IDP fullName matching and `onlyContainsUserCerts` / `onlyContainsCACerts` are supported.
- Reported as Can't be fully checked, never as a pass: policy mapping, requireExplicitPolicy and inhibitAnyPolicy, delta CRLs, indirect CRLs, and partitioned CRL distribution points that use `onlySomeReasons` (reasons).
- When the validator reaches a work limit on hostile input, the result is Can't be fully checked, never Valid.

**Known limitations**
- The operating system's trust store anchors only TLS server, TLS client and Any. The store says which roots are trusted for TLS, not for code signing or email, so for those purposes its roots aren't used as trust anchors and the Trust anchor check says it can't be checked. Choose a trust anchor file instead.
- An OCSP answer is used only while it is current at the time being checked. An answer without a next-update time counts as current for 24 hours after it was produced. After that, fetch again.
- When a CA delegates OCSP to a separate responder certificate, that responder's own revocation status isn't checked.
- A CRL counts only if its signer chains to the same trust anchor as the chain being checked (as RFC 5280 asks). If a CA is cross-certified, and your chain reaches it through one trust anchor while its CRL signer chains only to another, a revocation in that CRL can be missed.

**Signature algorithms**
- RSA (PKCS#1 v1.5 and PSS), ECDSA on P-256, P-384, P-521, secp256k1 and brainpoolP256r1 / brainpoolP384r1, Ed25519, and DSA (verify only). Hashes SHA-1 and SHA-2; MD5 and MD2 signatures are refused. Ed448 and brainpoolP512r1 signatures are reported as can't be checked.

**Fetching online**
- Fetch online is only ever started by you, from the button under a result that is missing an issuer or revocation evidence. Nothing is fetched in the background, and the status bar says "no network used" until you do. Every request is listed in the Network log.
- It uses plain HTTP only, with no TLS library, so `https://` addresses are never fetched: download the file yourself and open it.
- It doesn't go through a proxy. On a network that reaches the internet only through a proxy, download the file yourself and open it.
- It refuses addresses on your own computer and link-local addresses.
- OCSP POST redirects are not followed.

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
cargo test -p pki-core --test pkits
```

- `cargo test -p pki-core --test pkits` runs the certificate validator against the vendored NIST PKITS data (`crates/pki-core/tests/data/pkits/`).
- `cargo test -p pki-core --test openssl_crosscheck` compares our verdicts, and the check that fails, with `openssl verify` on chains it generates. It needs OpenSSL 3.4 or later as a test-time tool only, and prints a note and passes without checking anything when OpenSSL isn't installed.

The certificate fixtures in `crates/pki-core/tests/data/fixtures/` are generated by `sh tools/gen_pki_fixtures.sh`. It isn't a test command: it makes new keys, so every fingerprint and signature changes, and the screenshot tests and the tests that check serials and fingerprints fail until they are updated. Run it only when you mean to replace the fixtures.

`milestone_smoke` and `milestone2_smoke` in `app/tests/smoke.rs` walk through the main workflows end to end. Screenshot tests compare against the images in `app/tests/snapshots/`.

## No OpenSSL, no C crypto

All hashing, signature verification and encoding come from pure-Rust crates. The test `workspace_has_no_c_crypto_dependencies` (`crates/asn1-core/tests/no_c_deps.rs`) fails if `openssl-sys`, `ring`, `aws-lc` or a TLS library (`rustls`, `native-tls`) appears in the dependency tree.

## Project layout

- `crates/asn1-core`: parser, tree model, encoder, editing, value decoding, OID registry, schema modules, dumps and converters. No GUI code.
- `crates/pki-core`: certificates, CRLs and requests, signature checking, path validation, OCSP and the (http-only) fetcher. No GUI code.
- `app`: the egui application (package `rusty-asn1`, library `rusty_asn1`).
- `assets`: OID list, ASN.1 modules, sample files, fonts and icons.
- `tools`: scripts that build the data in `assets/`.
- `docs`: the design spec and the interface design deck.

## Roadmap

- Milestone 1: the ASN.1 workbench. Done.
- Milestone 2: certificates, requests and revocation lists, certificate chains, and path validation. Done.
- Milestone 3: workspace management. Next.

## Attribution

Bundled data and fonts come from other projects. See [NOTICE.md](NOTICE.md) for each source and its licence.

## Licence

Rusty ASN.1 is released under the MIT licence. See [LICENSE](LICENSE). Bundled data and fonts keep their own licences, listed in [NOTICE.md](NOTICE.md).
