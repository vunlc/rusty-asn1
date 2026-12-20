# Rusty ASN.1

A desktop workbench for viewing, editing and converting ASN.1 (BER/DER) data, written in Rust with egui.

![The certificate tree with the hex view and details pane](app/tests/snapshots/tree_certificate.png)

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
- Files with several items (a PEM bundle, a PKCS#7 `.p7b` file) show a list on the left. Certificates, CRLs and requests (CSR) are supported. A PKCS#12 file's certificates aren't listed here, because it is password-protected; with a workspace open, Import into workspace… reads it into the workspace (milestone 3).
- An item that can't be read is never skipped in silence: the Certificate view, the Certificates screen and the Validate screen say which file it is in and why.
- The validity line says when a certificate expires ("Expires in 120 days"), when it expired, or when it becomes valid. It is about the dates only: whether a certificate can be trusted is what the Validate screen answers.

**Certificates screen**
- Every certificate in every open file in one list, without duplicates, with its role (root, intermediate, end-entity). Choosing one shows its details, and it can be sent to the Validate screen.

**Validate screen**
- Pick a certificate (open a file, drop one on the window, or choose from your open documents), then the purpose (TLS server, TLS client, code signing, email, or any), a host name for TLS, the time to check at (now or a date), and what to trust: your operating system's trust store, an anchor file you choose, both, or the open workspace's trusted CAs (Workspace CAs, milestone 3).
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

### Milestone 3: workspace management

**Workspaces**
- A workspace is a folder you choose. It holds five subfolders, `keys`, `certs`, `requests`, `crls` and `templates`, and a `workspace.json` with what the files themselves can't hold: item names and comments, which CAs you trust, and each CA's CRL number and revocations. Everything else is plain PEM files that OpenSSL reads, and `workspace.json` is written with sorted keys, so a workspace works well in git.
- Create one with New workspace… (the folder must be empty) or open one with Open workspace…, from the switcher at the top of the sidebar, which also lists recent workspaces. One workspace is open at a time, and the last one is opened again when the app starts. The status bar shows the folder and how many keys, certificates, requests and CRLs it holds.
- The folder is read when the workspace opens and again whenever the window regains focus, so files added, changed or removed outside the app, `workspace.json` included, are picked up. A certificate and its key are linked by their public key, not by file name. Names and comments of items whose files are gone are dropped, and a toast says so.
- Private keys are stored unencrypted, as PKCS#8 PEM files with permissions 0600 (owner only); a verify-only key keeps the PEM label it was imported with. The Keys screen says so once, until you click Got it.
- The sidebar has Keys, Certificates, Requests, CRLs and Templates screens. The Keys, Requests and CRLs lists can be filtered and sorted by name or date. Keys and certificates can be renamed and given a comment. Every item can be exported and deleted (after a confirmation), and certificates, requests and CRLs can be opened in the ASN.1 workbench.

**Keys**
- Generate RSA 2048, 3072 or 4096, EC P-256, P-384, P-521 or secp256k1, and Ed25519 keys. Generating runs in the background; RSA 4096 can take several seconds.
- Import keys as PEM or DER: PKCS#8, PKCS#1 (RSA), SEC1 (EC) and traditional DSA. Encrypted keys are read with their password: encrypted PKCS#8 (PBES2 with PBKDF2 or scrypt, and the older PKCS#12 schemes) and OpenSSL's traditional encrypted PEM (`DEK-Info`). An encrypted key file in the `keys` folder shows as locked; Unlock… decrypts it for this session only, and the file stays encrypted.
- DSA, brainpool, Ed448, X25519 and X448 keys are listed with a "verify only" pill: they can be stored and their public keys used, but they don't sign anything here.
- The detail shows the type and size or curve, the file, its permissions and format, the fingerprint, and which certificates, requests and CRLs use the key.
- Export as PKCS#8 PEM or DER, as encrypted PKCS#8 PEM (PBES2: PBKDF2-HMAC-SHA256 with 600,000 rounds, AES-256-CBC), or the public key alone as PEM or DER. Exported private keys get permissions 0600, and an export into the workspace's own folder is refused.

**Requests**
- New request: choose a key, fill in the subject and the extensions to request, and create a PKCS#10 request. Requests can be imported, exported and viewed, and Sign… opens New certificate with the request's subject and key.

**Certificates**
- The Certificates screen lists the workspace's certificates, nested under their issuers, together with the certificates in your open files.
- New certificate: self-signed or signed by a workspace CA, from a key (or a new one, Generate…) or from a request. The panel takes the subject, the validity (days, months or years from a start date, optionally starting and ending at midnight UTC, or no well-defined expiry), the serial number, the hash, and the extensions: basic constraints, key usage, extended key usage, subject alternative names (`DNS:copycn` copies the common name), key identifiers, CRL distribution points, OCSP responders, CA issuers, certificate policies and name constraints. When a request is signed with Use the extensions in the request, its subject alternative names are copied (and its extended key usage, when the form sets none), and the other extensions it asks for are listed in a notice. A certificate made from a request is never a CA unless the form says so.
- Templates: the built-in CA, TLS server and TLS client templates, and your own. Choosing a template changes nothing by itself: Apply all, or Apply subject or Apply extensions under More template actions, fills in the form, as in XCA.
- Renew… makes a new certificate with the same key and subject, new dates and a new serial number, signed by the same issuer. The old certificate stays.
- Revoke… records a reason and a date for a certificate issued by a workspace CA; it takes effect for others when you generate a new CRL. Unrevoke removes the record.
- Trust this CA for validation marks a CA certificate as a trust anchor for Workspace CAs on the Validate screen. A self-signed CA created here is trusted from the start.
- Every certificate, request and CRL is read back and its signature checked before it is written. If anything fails, nothing is written and the panel says why.

**CRLs**
- Generate CRL…: choose a workspace CA, the next update (1 to 3650 days) and the hash. The CRL lists that CA's revocations, including those in its CRLs you imported, and its CRL number is one above that of every CRL of the CA in the workspace. CRLs can also be imported, exported and viewed.

**Templates**
- The Templates screen shows the built-in templates, which can be duplicated, and your own (New template), saved as JSON in the `templates` folder. A template holds a subject, extensions and a validity. Switching to another template while one has unsaved changes asks whether to save them, and so do switching or closing the workspace and quitting the app.

**Import and export**
- Import on the Keys, Certificates, Requests and CRLs screens, Import into workspace in the command palette, or drop files on the Keys, Requests, CRLs or Templates screen: keys, certificates, requests and CRLs as PEM or DER, PKCS#7 (`.p7b`) bundles, and PKCS#12 (`.p12`, `.pfx`) files, which ask for their password. Everything in a file is imported, and a key is matched to its certificate. The file you import from is never changed.
- Certificates export as PEM, DER, PEM with chain, PKCS#7 (`.p7b`), or PKCS#12 (`.p12`) with the key and chain; the panel says when the key is locked or not in the workspace, and the file then holds certificates only. The PKCS#12 export uses AES-256 and 600,000 PBKDF2 rounds; "PKCS#12, compatible with older systems" uses 3DES and SHA-1 for software that reads nothing newer.

**Validation with the workspace**
- On the Validate screen, Workspace CAs uses the CAs you trust in the open workspace as trust anchors. Whatever the trust choice, the workspace's certificates are offered first when the chain is built, and its CRLs are used as revocation evidence. For each workspace CA, validation uses the newest CRL that CA generated in this workspace; imported CRLs always count. A change to the workspace clears the result, as any other changed input does.

**Re-sign with workspace key**
- When a workspace with a key that can sign is open, a workbench tab whose document holds one certificate, CRL or request gets Re-sign with workspace key…, in the button row under the detail header, next to Open in ASN.1 workbench and Validate. It lists the workspace's signing keys, likely signers first, and signs the edited content again with the key you choose. It never happens by itself, and it can be undone.

**Commands**
- The command palette (Cmd/Ctrl+K) also lists the workspace commands: Keys, Requests, CRLs, Templates, New workspace, Open workspace, Close workspace, Import into workspace, New key, New certificate, New request, Generate CRL and Re-sign with workspace key.

**Known limitations**
- Private keys are stored unencrypted at rest, by design, protected by file permissions 0600. On Windows that mode doesn't apply: key files get the permissions of the folder they are in.
- New certificates get a random 16-byte serial number unless you type one. There are no per-CA serial counters.
- Deleting a workspace item is permanent: it deletes the file, and there is no undo.
- A revocation that comes from an imported CRL can't be undone with Unrevoke; delete that CRL instead.
- A revocation is checked only after a CRL that lists it is generated.
- PKCS#12 files encrypted with RC4, or protected with PBMAC1, can't be read.
- The compatible PKCS#12 export uses 3DES and SHA-1, which are weak; use it only for software that can't read the default format.
- DSA, brainpool, Ed448, X25519 and X448 keys are verify-only: they can't sign certificates, requests or CRLs.
- Name constraints can't be edited for directory names (only DNS names, email addresses, URIs and IP address ranges).
- Changes made to the folder outside the app are picked up when the window regains focus, not while it has focus.
- Very large workspaces (thousands of files) can pause the window briefly when they are opened or the window regains focus.
- Changes to `workspace.json` made by another copy of the app, or by git, are picked up when the window regains focus. An action that would overwrite them is refused, the workspace is reloaded, and the action must be done again.

## Build and run

Requirements: a Rust toolchain that supports edition 2024 (developed with rustc 1.100). No C compiler or system libraries beyond what your platform's GUI needs.

```
cargo run --release -p rusty-asn1 -- [file]
```

The optional `file` opens in a tab at start-up.

### macOS app bundle

```
tools/build_macos_app.sh             # this Mac's architecture
tools/build_macos_app.sh --universal # Apple silicon + Intel (needs both Rust targets)
```

This writes `target/bundle/macos/Rusty ASN.1.app`, ad-hoc signed, so it runs on the Mac that built it. To give it to other people, sign it with a Developer ID (`SIGN_IDENTITY="Developer ID Application: …"`) and notarise it, or macOS will block it after download. `--out DIR` chooses another folder, and `BUNDLE_ID` sets the bundle identifier. Run `tools/build_macos_app.sh --help` for details.

## Test

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p pki-core --test pkits
```

- `cargo test -p pki-core --test pkits` runs the certificate validator against the vendored NIST PKITS data (`crates/pki-core/tests/data/pkits/`).
- `cargo test -p pki-core --test openssl_crosscheck` compares our verdicts, and the check that fails, with `openssl verify` on chains it generates. It needs OpenSSL 3.4 or later as a test-time tool only, and prints a note and passes without checking anything when OpenSSL isn't installed.
- `cargo test -p pki-core --test openssl_m3` checks that OpenSSL reads the keys, requests, certificates, CRLs, PKCS#7 and PKCS#12 files a workspace creates, and compares our verdicts with `openssl verify`. It has the same OpenSSL requirement and skips the same way.

The certificate fixtures in `crates/pki-core/tests/data/fixtures/` are generated by `sh tools/gen_pki_fixtures.sh`. It isn't a test command: it makes new keys, so every fingerprint and signature changes, and the screenshot tests and the tests that check serials and fingerprints fail until they are updated. Run it only when you mean to replace the fixtures.

`milestone_smoke`, `milestone2_smoke` and `milestone3_smoke` in `app/tests/smoke.rs` walk through the main workflows end to end. Screenshot tests compare against the images in `app/tests/snapshots/`.

## No OpenSSL, no C crypto

All hashing, signature verification and encoding come from pure-Rust crates. The test `workspace_has_no_c_crypto_dependencies` (`crates/asn1-core/tests/no_c_deps.rs`) fails if `openssl-sys`, `ring`, `aws-lc` or a TLS library (`rustls`, `native-tls`) appears in the dependency tree.

## Project layout

- `crates/asn1-core`: parser, tree model, encoder, editing, value decoding, OID registry, schema modules, dumps and converters. No GUI code.
- `crates/pki-core`: certificates, CRLs and requests, signature checking, path validation, OCSP and the (http-only) fetcher; since milestone 3 it also generates and imports keys, creates and signs certificates, requests and CRLs, reads and writes PKCS#8, PKCS#7 and PKCS#12, and stores workspaces. No GUI code.
- `app`: the egui application (package `rusty-asn1`, library `rusty_asn1`).
- `assets`: OID list, ASN.1 modules, sample files, fonts and icons.
- `tools`: scripts that build the data in `assets/`.
- `docs`: the design spec and the interface design deck.

## Roadmap

- Milestone 1: the ASN.1 workbench. Done.
- Milestone 2: certificates, requests and revocation lists, certificate chains, and path validation. Done.
- Milestone 3: workspace management. Done.

## Attribution

Bundled data and fonts come from other projects. See [NOTICE.md](NOTICE.md) for each source and its licence.

## Licence

Rusty ASN.1 is released under the MIT licence. See [LICENSE](LICENSE). Bundled data and fonts keep their own licences, listed in [NOTICE.md](NOTICE.md).
