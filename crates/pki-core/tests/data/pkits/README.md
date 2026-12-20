# NIST PKITS test data

Public Key Interoperability Test Suite (PKITS) certificates and CRLs, used by `crates/pki-core/tests/pkits.rs`.

## Provenance

- Archive: `https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip`, 3,052,513 bytes, SHA-256 `592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665`.
- Retrieved: 2026-12-20 (hash verified before copying).
- Test descriptions (not vendored): `https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS.pdf`, SHA-256 `506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea`.
- Licence: a work of the US federal government (NIST), so it is in the public domain in the United States (17 U.S.C. section 105).

Only two paths of the archive are vendored:

```
unzip -q PKITS_data.zip 'certs/*' -d crates/pki-core/tests/data/pkits/
unzip -q PKITS_data.zip 'crls/*'  -d crates/pki-core/tests/data/pkits/
```

That gives `certs/` (405 files) and `crls/` (173 files). The `pkcs12/`, `smime/`, `certpairs/` and LDIF parts are not vendored. A `.gitattributes` marks the files as binary.

## cases.tsv

One row per case variant, tab-separated, no header: `id`, `settings`, `expect`, `files`.

- `files` is space-separated and never lists `TrustAnchorRootCertificate.crt` or `TrustAnchorRootCRL.crl`, which every case uses. The target is the last `.crt`; the other `.crt` files form the pool; every `.crl` is passed as a CRL.
- `settings` is `-` (any policy, explicit policy off) or a comma list of `explicit` and `p1`/`p2`/`p1+p2` (initial-policy-set of NIST-test-policy-1 `2.16.840.1.101.3.2.1.48.1` and/or -2 `...48.2`).
- `expect`:
  - `pass`: `Verdict::Valid`
  - `fail`: `Verdict::Invalid`
  - `unsupported`: exactly `Verdict::Unsupported` (PKITS says valid, but the path uses something the spec lists as unsupported)
  - `not_valid`: `Invalid` or `Unsupported` (PKITS says invalid, or the result depends on unsupported policy processing)

241 rows: 69 pass, 79 fail, 35 unsupported, 58 not_valid. This is the spec's "Validator bar (PKITS)": the validator must never report Valid where PKITS says invalid, and must report Unsupported, not Valid or Invalid, where it can't do what the case needs. The rows are copied verbatim from the plan's Appendix A and must not be edited to make a row pass.

Validation time is 2020-06-01T00:00:00Z, `Purpose::Any`, no hostname, `RevocationMode::Require`.
