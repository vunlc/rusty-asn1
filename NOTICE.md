# Third-party notices

Rusty ASN.1 bundles data and fonts from the following projects.

| Item | Licence | What was taken |
|------|---------|----------------|
| ASN1Viewer | Apache-2.0 | ASN.1 module definitions (`assets/asn1-modules`), sample files (`assets/samples`), test fixtures, and the OID list |
| dumpasn1.cfg by Peter Gutmann | Not stated in the copy distributed with ASN1Viewer | Origin of the OID list distributed with ASN1Viewer |
| XCA | BSD | `misc/oids.text`, merged into `assets/data/oids.txt` |
| XCA | BSD | The built-in CA, TLS server and TLS client certificate templates are adapted from XCA's `misc/CA.xca`, `TLS_server.xca` and `TLS_client.xca`. Only the values were taken (subject fields, extensions, validity), no code |
| Inter | OFL-1.1 | `assets/fonts/Inter-Regular.ttf`, `Inter-SemiBold.ttf` |
| JetBrains Mono | OFL-1.1 | `assets/fonts/JetBrainsMono-Regular.ttf` |
| NIST PKITS (Public Key Interoperability Test Suite) | Public domain (US government work, 17 U.S.C. §105) | `crates/pki-core/tests/data/pkits/`: test certificates and CRLs. Test data only, not shipped in the binary |

## Rust crates used for cryptography and networking

These are linked into the application (versions from `Cargo.lock`). All are pure Rust, with no OpenSSL and no TLS library.

| Crate | Version | Licence |
|-------|---------|---------|
| der | 0.8.3 | Apache-2.0 OR MIT |
| spki | 0.8.1 | Apache-2.0 OR MIT |
| const-oid | 0.10.3 | Apache-2.0 OR MIT |
| x509-cert | 0.3.2 | Apache-2.0 OR MIT |
| x509-ocsp | 0.3.0-rc.1 | Apache-2.0 OR MIT |
| rsa | 0.10.0 | MIT OR Apache-2.0 |
| p256 | 0.14.0 | Apache-2.0 OR MIT |
| p384 | 0.14.0 | Apache-2.0 OR MIT |
| p521 | 0.14.1 | Apache-2.0 OR MIT |
| k256 | 0.14.0 | Apache-2.0 OR MIT |
| bp256 | 0.14.0 | Apache-2.0 OR MIT |
| bp384 | 0.14.0 | Apache-2.0 OR MIT |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT |
| dsa | 0.7.0 | Apache-2.0 OR MIT |
| crypto-bigint | 0.7.12 | Apache-2.0 OR MIT |
| sha1 | 0.11.0 | MIT OR Apache-2.0 |
| sha2 | 0.11.3 | MIT OR Apache-2.0 |
| signature | 3.0.0 | Apache-2.0 OR MIT |
| ed25519-dalek | 3.0.0 | BSD-3-Clause |
| curve25519-dalek | 5.1.0 | BSD-3-Clause |
| rustls-native-certs | 0.8.5 | Apache-2.0 OR ISC OR MIT |
| ureq | 3.6.0 | MIT OR Apache-2.0 |
| aes | 0.9.4 | MIT OR Apache-2.0 |
| cbc | 0.2.1 | MIT OR Apache-2.0 |
| des | 0.9.0 | MIT OR Apache-2.0 |
| rc2 | 0.9.0 | MIT OR Apache-2.0 |
| ctr | 0.10.1 | MIT OR Apache-2.0 |
| cipher | 0.5.2 | MIT OR Apache-2.0 |
| inout | 0.2.6 | MIT OR Apache-2.0 |
| block-padding | 0.4.2 | MIT OR Apache-2.0 |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT |
| aead | 0.6.1 | MIT OR Apache-2.0 |
| ghash | 0.6.0 | Apache-2.0 OR MIT |
| polyval | 0.7.3 | Apache-2.0 OR MIT |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 |
| hmac | 0.13.0 | MIT OR Apache-2.0 |
| pbkdf2 | 0.13.0 | MIT OR Apache-2.0 |
| scrypt | 0.12.0 | MIT OR Apache-2.0 |
| salsa20 | 0.11.0 | MIT OR Apache-2.0 |
| pkcs5 | 0.8.1 | Apache-2.0 OR MIT |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT |
| getrandom | 0.4.4 | MIT OR Apache-2.0 |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |

Asn1Editor.WPF (MIT) is credited as feature inspiration only; no code or data was taken from it.
