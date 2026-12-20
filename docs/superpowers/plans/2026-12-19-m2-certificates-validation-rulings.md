# M2 certificates, chains and validation — decisions made during execution

Every ruling the controller made while executing [the M2 plan](2026-12-19-m2-certificates-validation.md), copied from the execution ledger. Each says what was decided, why, and what it costs if wrong. The last block lists findings parked for follow-up after the final review.

## Pre-flight conflict scan

| Tasks | Shared file/interface | Finding |
|---|---|---|
| 1 → 2–13 | `ParseError`, empty module files, fixtures | OK. Task 1 creates every module file empty, so later "Create" lines for `ocsp.rs`/`fetch.rs` (Task 12) and the Task 8 edit of `ocsp.rs` (not in Task 8's Files) are really modifications. Fixture `int-nc.pem` dirName is written in display order (`O=…,C=US`, l.127) but `Name::is_within` (l.183) is an RDN-prefix test in DER order: see conflict 16. |
| 1 → 13 | openssl generation conventions | Task 1 pins CRL dates (`-crl_lastupdate`, hand-written `index.txt`, l.156); Task 13 doesn't, and today (2026-12-19) is after its check time T: conflict 3. |
| 2 → 3, 4, 9, 10 | `DerReader`/`Tlv`, `Name::{matches,is_within,email_addresses}`, `time::display` | Signatures consistent. `time::display` already ends in ` UTC` (l.175) while message templates write `{x} UTC` (l.721, 722, 967, 999, 1006); tests expect one `UTC`: conflict 17. |
| 3 → 4 | `Certificate::display_name` (SAN fallback), `role()` | Task 3 promises SAN fallback "(Task 4)" (l.275) and a `role()` "filled in Task 4"; Task 4's Produces (l.369) updates `role()` only, not `display_name`. Minor: add it to Task 4. |
| 3 → test helpers (3, 6, 7, 12) | `test_util` | `test_util` defines only `fixture` and `sample` (l.299); tests also call `fixture_path` (l.311, 550, 645, 1194) and `fixture_dir` (l.637). Add both to `test_util`. |
| 3 → 5, 7, 17 | `asn1_core::input::decode_input` | PEM bundles decode to concatenated DER (input.rs), so `extract` offsets match the workbench document bytes. OK. |
| 4 → 9 | `Constraint`, `NameConstraints.has_min_max`, `GeneralName` | Consistent (`Ip{addr,mask}` ↔ `ip_within(ip, addr, mask)`). |
| 4 → 10 | `Idp`, `DistributionPoint.{has_reasons,has_crl_issuer,relative_name}`, `issuer_alt_names` | Consistent. Verified x509-cert `IssuingDistributionPoint` and `DistributionPointName` shapes. |
| 4 (x509-cert) | `CertificatePolicies` qualifiers | `PolicyQualifierInfo.qualifier` is `Option<Any>`, so the policies extension decodes. But x509-cert 0.3.2's `UserNotice.notice_ref` is typed `Option<GeneralizedTime>` and `DisplayText` only has IA5/UTF8: decoding qualifiers through `x509_cert::UserNotice` would fail on the bundled Visa CAs (noticeRef present) and PKITS 4.8.x. "Decoded leniently" (l.364) must mean hand-decoding the `Any`. Guidance, not a conflict. |
| 5 → 14, 15, 16, 17 | `Extracted`, `Item.offset`, `segment_label` | Consistent as types. `segment_label` values "Certificate"/"Certificates" collide with existing UI labels: conflict 1. |
| 5 → 7 | `extract_input` → `anchors_from_bytes` error text | Consistent (`InputError` Display is the M1 message). |
| 6 → 8, 10, 12 | `sig::verify(alg, msg, sig, key, inherited)` | Consistent. dsa 0.7 `Components::from_components` checks aligned sizes, so 1024/160 (PKITS) and 2048/256 work with leading zeros stripped, as the plan says. |
| 7 → 8 | `build_paths`, `CandidatePath`, `TrustAnchors.label()` | Shapes consistent. `build_paths` orders by `Utc::now()` (l.601), not the validation time: conflict 13. |
| 7 → 10 | `build_paths` + `validate_path` for CRL signers | Rule (b) needs a validation at `depth + 1` (l.1003) but `validate_path` (l.694) has no depth parameter: conflict 7. |
| 8 → 9 | `path.rs` steps 5 and 14, `Check` | Consistent. Policy `apply` runs at step 5 while `policy_unsupported` is set at step 6 of the same CA; order works because the flag stops later certificates. |
| 8 → 10 | revocation step 4, `check(..., anchor: &Arc<Certificate>, depth)` | Task 8 partial paths run "exactly as above" (l.758), including step 4, but Task 10's `check` requires an anchor (l.961): conflict 6. `issuer_cert: None` case (anchor without certificate fields) is dead in M2 (anchors are always `Certificate`s). |
| 8 → 12 | `OcspEvidence` / `ocsp::OcspStatus` shell | Task 8's `OcspEvidence` derives `Debug, Clone` (l.671), so Task 12's `OcspStatus` (l.1163, no derives shown) needs `Debug, Clone`. |
| 8 → 17 | `CertReport::badge()`, `ValidationResult::{heading, body}`, `LinkStatus` | `badge()` must tell Expired from NotYetValid but `CertReport` has no time and `Check` has no sub-kind (l.685–686): conflict 15. "Set the issuer's `link`" (l.719) reads as storing the link on the issuer's report, but tests (l.789, 821) put it on the subject's report; state "on `c`'s report". |
| 10 → 11 | `crl_scope` rules ↔ `cases.tsv` mapping | Consistent in wording (l.1106–1109). |
| 10 → 12 | Revocation texts starting "No CRL"/NotChecked → CRL planning | Consistent. |
| 12 → 17, 18 | `Fetched`, `FetchLogEntry`, `"fetched"` pool label, `validate_online` | Labels consistent. Task 18's expected request count contradicts Task 12's planning rules: conflict 5. `requests()` is undefined for log entries that did no I/O (https rejected). |
| 13 ↔ 1 | openssl CLI conventions | See conflicts 3 and 4. |
| 14 → 15, 16, 17 | `pki/mod.rs` with `cert_list::CertListState`, `validate_view::ValidateState`, `validate_view::{export_dialog, set_target_from_tab, run}` stubs | Task 14 needs both modules to exist, but its Files list creates only `pki/mod.rs` (l.1256), Task 15 calls `validate_view` stubs without listing the file (l.1315), and Tasks 16/17 say "Create": conflict 8. |
| 14 → 17, 18 | `Job`/`JobRunner`, `PkiState.{roots,fetcher}`, `ValidatePrefs`, `app.now()` | Types consistent. Task 17 uses `Job::spawn` with no place to store or poll the job until Task 18: conflict 9. |
| 14 ↔ M1 | `RustyApp::new` builds on `new_for_test` and overrides fields | Matches the existing pattern (app.rs:188–200). OK. |
| 14 ↔ M1 | `Settings` `#[serde(default)]` | Present (settings.rs), so the `validate_prefs_roundtrip` "missing field" case works. `TrustPref` needs `Serialize, Deserialize, Clone, Debug, PartialEq, Default` (not shown, l.1270). |
| 15 ↔ M1 | `input_panel::view_switch(ui, tab, schemas)` | It has no access to `app.pki`, and `shell::document` holds `&mut tab` while calling it (shell.rs:250–256). The segment label must be computed with `extracted(app, i)` first and passed in (signature change). |
| 15 ↔ M1 tests | label "Certificate" | The tree header shows the schema type pill "Certificate" (tree_view.rs:355). Adding a "Certificate" segment makes `h.get_by_label("Certificate")` in app/tests/ui.rs:369 and :484 find two nodes and panic: conflict 1. |
| 15 → 16 | `show_item`, `status_line`, `open_in_workbench`, `DetailAction` | Consistent (`ListedCert.{tab_uid,item,offset}` supply every argument). Tasks 15 and 16 both handle `DetailAction`; share one handler instead of copying it. |
| 15/16 → 17 | `set_target_from_tab(app, tab_uid, item)`; `Target.leaf` | `item`/`leaf` index `extracted.items`, but `choose_leaf(&[Arc<Certificate>])` (l.1419) returns an index into the certificate list: conflict 14. |
| 16 → 19 | status `{n} certificates in {m} open files` | `m` is undefined; Task 19 expects 2 with 4 tabs open: conflict 12. |
| 17 → 18 | `ValidateState.pending: Option<Pending>`, `Pending` placeholder | Placeholder is a private type in a pub field (`private_interfaces` warning, fails `clippy -D warnings` if left), and the derive gives `at_now = false`: conflict 10. Task 18 must also edit `shell.rs` (`poll` every frame, l.1498), not in its Files (l.1491). |
| 17 ↔ M1 | `open.rs::handle_dropped_files(app, Vec<egui::DroppedFile>)`, test `DroppedFile { bytes, name, .. }` | In egui 0.38 `DroppedFile` is a trait and `RawInput.dropped_files` is `Vec<DroppedFileHandle>` (egui-0.38.1/src/data/input/dropped_file.rs): conflict 2. Task 17 also needs app.rs's private `read_capped` (app.rs:131) to become `pub(crate)`. |
| 17/18 ↔ settings | `prefs.anchor_file` → `anchor_certs` | Only the "Choose anchor file…" button loads `anchor_certs`; tests and app restarts set the pref without it: conflict 11. |
| 19 ↔ 1, 12 | NOTICE licences | rsa's licence string is `MIT OR Apache-2.0`, the plan groups it under `Apache-2.0 OR MIT` (l.1536) while asking to check strings against `cargo metadata`. Cosmetic. |
| Review Focus ↔ 12 | pinned test names | l.50 names `http_fetcher_caps_body_at_16_mib`; Task 12 calls it `http_fetcher_get_and_caps_body_at_16_mib` (l.1191). |
| Task | Self-consistency | Finding |
|---|---|---|
| 1 | Mostly | Files and steps agree. Guard strings are safe (`"rustls "` doesn't match `rustls-native-certs`/`rustls-pki-types`; `"openssl "` doesn't match `openssl-probe`). Fixture `int-nc` dirName order is ambiguous (conflict 16). Committing `root.key`/`int.key` is intended (test keys). |
| 2 | Yes | Tests match the specified rules (pivot 50, fraction dropped, indefinite/truncated rejected). `rdn_matches` is referenced but not listed; trivial. |
| 3 | Partly | Test helpers `fixture_path`/`fixture_dir` missing from `test_util`. `display_name` SAN fallback can't exist until Task 4. Step 4's `crl_sample_parses` is "if you added a timing test" but Review Focus 5 relies on fast CRL parsing: make it required. Expected values check out (serial hex, fingerprint format, DSA 2048). |
| 4 | Yes | Tests match the fixtures (unknown ext hex `0C05…`, SAN/AIA order). UserNotice must be hand-decoded (x509-cert bug noted above). `BasicConstraints.path_len_constraint` is `u8` in x509-cert; >255 fails closed, fine. |
| 5 | Yes | Tests match rules; PNG bytes stop at an unreadable header; PFX/PKCS#8 detection holds for the samples. |
| 6 | Mostly | Files list omits where `Certificate::verify_self_signature` lives (fine in `sig.rs`). `secp256k1_high_s_accepted` and `md5_is_unsupported` bodies are comments only (l.559, 567): write real assertions. |
| 7 | Mostly | Tests agree with the rules (duplicate/anchor skipping, longest partial = 3). Same-name loop test's `paths.len() <= 64` (l.650) is trivially true (no anchors → exactly one partial path); assert something about bounded work instead. Wall-clock ordering: conflict 13. |
| 8 | Mostly | All expected strings recomputed and match (59 days, pathLen 0 text, `PASS` + 9 spaces, `sig p256`). `tampered_signature_fails` body is a comment (l.824–826). `{m} CAs below it` gives "1 CAs" for m=1 (copy defect). Link placement wording (l.719). Files omit `ocsp.rs` shell. |
| 9 | Yes | Tests agree with the rules (wildcard, IP, email, policy set model: both cases worked through). Depends on fixture dirName order (conflict 16). |
| 10 | Mostly | Every test expectation re-derived against the rules and fixtures and holds. Interface needs `Option` anchor and a depth-aware `validate_path` (conflicts 6, 7). |
| 11 | Yes | Appendix A counts and format verified (241; 69/79/35/58; settings only `-`, `explicit`, `explicit,p1`, `explicit,p2`, `explicit,p1+p2`). PKITS files not available offline, so file names were not checked. |
| 12 | Mostly | ureq API calls exist in 3.6.0. `ocsp_request_matches_openssl` needs the CertID SHA-1 AlgorithmIdentifier to carry NULL parameters (OpenSSL writes them); not stated (l.1174). `http_fetcher_…` and `garbage_ca_issuer_…` bodies are comments. Partial-path revocation behaviour that round 1 depends on is undefined (conflict 6). |
| 13 | No | Generated CRLs/revocations dated "now" (after T) make `good` fail in OpenSSL and `revoked` pass in ours (conflict 3). `pathlen` passes for the wrong reason (conflict 4). |
| 14 | Partly | Files list vs stub modules (conflict 8). Test helpers `fixture`/`t` for app tests aren't described (only `harness()`). Snapshot claim holds: the palette shows the first 8 commands, which don't change. |
| 15 | Partly | "Certificate"/"Certificates" label collisions break its own tests and two M1 tests (conflict 1); app/tests/ui.rs isn't in its Files. `critical` appears twice on leaf.pem, so "label exists" checks need `query_all`. `view_switch` signature change. |
| 16 | Partly | `{m}` undefined (conflict 12). Hierarchy and filter tests agree with the rules. |
| 17 | No | `DroppedFile` API (conflict 2), `Job::spawn` without storage (conflict 9), `at_now` default (conflict 10), anchor-file loading (conflict 11), index space (conflict 14), "Validate" label collision (conflict 1). "Valid" and "Signature verified" appear several times on the result, so existence checks need `query_all`. Expected strings for the Visa sample verified (expiry text, 2 of 3). |
| 18 | No | "· 2 network requests" contradicts its own parenthetical and Task 12's rules (conflict 5). Files omit `shell.rs`. |
| 19 | Partly | Smoke step 3 depends on conflict 12; step 4 "click Validate" hits conflict 1. Release run expectation (Untrusted root) is consistent with Task 8. |

## Rulings

- Ruling: IDP read narrowly (support distributionPoint fullName + onlyContainsUser/CACerts; onlySomeReasons, indirect/cRLIssuer, attribute certs, nameRelativeToCRLIssuer, delta, freshestCRL Unsupported) — real CA CRLs carry an IDP; otherwise revocation is useless in practice — cost: more Task 10 code.
- Ruling: accept planner conflicts 1,3,4,5,6 (own outer DER reader for pre-1970 UTCTime; OS roots as anchors only; policy inputs supported, policy extensions Unsupported; stricter-than-RFC anchor dates / intermediate EKU / SAN-only hostname; PKCS#12 and workspace anchors to M3) — each is fail-closed or a scope deferral — cost: some valid chains a browser accepts may show Invalid (CN-only hostnames).
- Ruling P1 [T15,T16,T17,T19]: labels stay as the plan's copy; tests use a shared helper that clicks the match outside the sidebar and `query_all` for existence checks; Task 15 updates M1 tests ui.rs:369/:484 and adds ui.rs to its Files — copy is the spec's, tests adapt — cost: helper code.
- Ruling P2 [T17]: drop handling takes egui 0.38's dropped-file handles (`Vec<DroppedFileHandle>` / the `DroppedFile` trait); tests implement the trait — plan text doesn't compile — cost: none.
- Ruling P3 [T13]: openssl-generated CRLs/revocations use `-crl_lastupdate`/explicit dates and a hand-written index.txt, so every artefact is dated before T=2026-06-01 — otherwise both sides disagree for the wrong reason — cost: none.
- Ruling P4 [T13]: generate the sub-CA's CRL in the pathlen scenario and assert we report a PathLength failure (not a revocation failure) — test must pin the check — cost: one more fixture.
- Ruling P5 [T18]: expected count follows Task 12's rules (4 requests: int.cer, int.crl 404, root.crl 404, OCSP POST); `requests()` counts only requests actually sent (https rejected before I/O counts 0) — cost: none.
- Ruling P6 [T8,T10]: revocation::check takes `Option<&Arc<Certificate>>` anchor; on a partial path the topmost certificate's revocation is NotChecked — fail-safe, not Pass — cost: none.
- Ruling P7 [T8,T10]: internal `validate_path_at(…, depth)`; public `validate_path` calls it with 0; CRL-signer validation uses depth+1 and is capped at 1 — cost: none.
- Ruling P8 [T14,T15,T16,T17]: Task 14 creates stub modules `pki/cert_list.rs` and `pki/validate_view.rs` with the stubs PkiState/commands need; Tasks 16/17 modify (not create) them — cost: none.
- Ruling P9 [T17,T18]: Task 17 validates synchronously on Run; Task 18 moves it to the background job and adds polling — cost: a brief UI stall on huge inputs until T18.
- Ruling P10 [T17,T18]: ValidateState gets a manual `Default` with at_now = true; no `Pending` field until Task 18 defines it as a pub enum with real variants (clippy clean) — cost: none.
- Ruling P11 [T17]: run() loads anchor_certs from prefs.anchor_file when set and not yet loaded (and on restart); errors become an explained anchor-file failure — cost: none.
- Ruling P12 [T16,T19]: "{m} open files" = tabs containing at least one certificate — cost: wording only.
- Ruling P13 [T7]: build_paths takes the validation time (input.time) for candidate ranking; no Utc::now() in pki-core outside a documented default — explicit-time constraint — cost: none.
- Ruling P14 [T17]: one index space: choose_leaf returns an index into `items`; Target.leaf uses the same — cost: none.
- Ruling P15 [T8]: CertReport gains a validity state field so badge() distinguishes Expired / NotYetValid — cost: none.
- Ruling P16 [T1,T9]: fixture DNs (incl. int-nc dirName) are written in DER order C then O, so the RDN-prefix match in Task 2 works and leaf-nc-ok passes — cost: none.
- Ruling P17 [T8,T10]: explanation templates insert time::display (which already ends " UTC") without another "UTC"; counts pluralise ("1 CA below it") — cost: none.
- Ruling P18 [T6,T7,T8,T12]: comment-only test bodies must be written as real assertions from their comments; `paths.len() <= 64` becomes an assertion against the builder's documented cap constant plus a wall-clock bound — rubric: tests that assert nothing are defects — cost: none.
- Ruling P19 [various]: Review Focus name aligned to Task 12's test name; test_util adds fixture_path/fixture_dir [T1]; Task 18 Files include shell.rs; app.rs read_capped becomes pub(crate) [T14]; OCSP CertID uses SHA-1 with NULL params to match ocsp-req.der [T12]; OcspStatus derives Debug, Clone [T8]; x509-cert 0.3.2 UserNotice.notice_ref is mistyped, so policy qualifiers are decoded by hand [T4] — cost: none.
- Ruling T1-a: OCSP fixtures' thisUpdate is 2026-12-19 (openssl ocsp has no fixed time); OCSP tests use T = 2040-01-01 as the plan already states — cost: none.
- Ruling T1-b: pki-core's temporary `[lints.cargo] unused_dependencies = "allow"` is removed by the task that makes the last pinned crate used, at the latest Task 19 — cost: none.
- Ruling T1-c: test_util stays #[cfg(test)] pub(crate); integration tests (tests/*.rs) share helpers via tests/common/mod.rs created by the first integration-test task — cost: a few duplicated lines.
- Ruling: promote Task 3 review Minor 3 (raw serial-byte comparison in Crl::find) to Important — a non-minimal serial would silently miss a revocation, violating fail-closed — cost: a small normalisation step.
- Ruling S6: name display escaping becomes an allowlist — keep ASCII graphic chars (and inner U+0020 under the RFC 4514 rules) and non-ASCII chars with char::is_alphanumeric(); escape everything else as \XX UTF-8 hex (no new crate) — a denylist can't be complete, fail closed — cost: some legitimate non-ASCII punctuation and combining marks display as escapes. Queued as Task 2 fix round 2 after the round-1 re-review.
- Ruling: keep non-compiling a4c6351 + repair f5a23e3 unsquashed — squashing would rewrite history under a concurrently committing agent — cost: one non-bisectable commit.
- Ruling: park homoglyphs and stacked combining marks in displayed names — inherent to any allowlist that keeps non-Latin scripts; the fingerprint, not the name, is the identity shown for trust decisions — cost: a look-alike name can still mislead a reader who doesn't check the fingerprint.
- Ruling T4-a: accept extensions decoded with our own DerReader instead of x509-cert (mistyped UserNotice, panic-free bounded reader already exists); x509-cert stays pinned only if a later task (x509-ocsp) needs it, else Task 19 drops it — cost: more own decoding code to maintain.
- Ruling T4-b: shared 4096-item budget per extension, exceeding it is Err (fail closed) — cost: a pathological but valid cert is shown as unreadable.
- Ruling S10': quote URIs in summaries when they contain , ; " or space (not always) — the brief's verbatim tests expect plain URLs and an unquoted URI then can't contain a separator — cost: none.
- Ruling: park ext.rs split (~2000 lines incl. tests) — follows the plan's file map; refactor, not a defect — cost: a larger file to navigate.
- Ruling: accept the extra malformed-SignedData problem string — a recognised-but-damaged container should be explained — cost: none.
- Ruling T6-a: accept sig limits — RSA 1024..=16384 bits checked before math (decode via RsaPublicKeyRef + new_with_size_limits), exponent > 2^33−1 Unsupported, DSA only the four standard (L,N) sizes, ECDSA sig alg with NULL params and PSS without params fail, malformed explicit DSA params Invalid (no fallback to inherited) — all fail closed — cost: rare non-conforming real certs fail.
- Ruling: keep RSA signature-length == k, DER-strict RSAPublicKey, exact PSS saltLength equality (brief) — RFC 8017/4055-conformant and fail closed — cost: rare non-conforming certs OpenSSL accepts show Invalid; Task 13 cross-check must expect these as known disagreements if they appear.
- Ruling T7-a: build_paths(target, anchors, sources, time, opts) — 5th arg per P13; Task 8 passes input.time — cost: none.
- Ruling T7-b: accept that a same-name flood matching SKI and validity placed before the real intermediate can exhaust the step budget → partial path (bounded, fails closed) — cost: a crafted bundle can make a valid chain show as not anchored.
- Ruling T8-a: until Tasks 9/10, stubs fail closed — name constraints in force → Unsupported below; initial_explicit_policy → Unsupported on target; revocation BestEffort → NotChecked, Require → Unsupported (brief said no-op) — a no-op would show constraint violations as Valid — cost: none (defaults unchanged).
- Ruling T8-b: accept wording fixes (singular "The certificate passed every check.", pluralised counts, KU Pass lists only purpose-relevant usages) — sentence-case, correct grammar — cost: none.
- S13 (Important, fail-open): PROCESSED critical-extension list contains extensions the validator doesn't enforce (issuerAltName, freshestCRL — ruled Unsupported, subjectInfoAccess, privateKeyUsagePeriod, subjectDirectoryAttributes…). Ruling: PROCESSED = only extensions actually enforced; critical-but-not-enforced → Unsupported (freshestCRL, per IDP ruling) or Fail where RFC 5280 says MUST be non-critical (subjectDirectoryAttributes, AKI, SKI, issuerAltName SHOULD? — follow RFC: AKI/SKI/SDA MUST non-critical → Fail); explain each.
- Ruling T8-c: when the target is an anchor (empty path), run the full target checks (KU, EKU, hostname, critical extensions, validity) on it for every purpose; its report keeps TrustAnchor Pass; tests: self-signed server cert in anchors with wrong hostname → Invalid; OS-root-style CA (KU keyCertSign only) for TLS server → Invalid — spec anti-goal — cost: none.
- Task 8 fix round 1 done (617091e). Rulings: T8-d anchor badged Trusted only with no Fail/Unsupported check (prevents Trusted on a failing anchor target); T8-e CRLDP and SAN stay in the enforced set (read by revocation and hostname/name-constraint checks) — cost: none.
- Ruling T8-f: AIA/SIA/freshestCRL critical → Unsupported (not Fail) kept — both non-Valid, label only — cost if wrong: wording.
- Ruling T9-a: the anchor's own name constraints apply to the path (as OpenSSL and Go do); unreadable anchor NC → Fail — stricter than RFC optional, fail-closed — cost if wrong: some valid paths rejected.
- Ruling T9-b: accept the extra fail-closed rules (malformed DNS/email/URI host under a matching constraint → Fail; wildcard counts as inside the excluded subtree; one trailing dot ignored) — never a false Valid — cost if wrong: some edge certs rejected.
- Ruling T9-c: min/max → Unsupported takes precedence over a definite Fail from another CA, as the brief says — both non-Valid — cost: label only.
- Ruling T9-d: under URI constraints, a URI whose host is an IP literal (bracketed IPv6 or dotted IPv4) → Fail. This follows the RFC 5280 §4.2.1.10 MUST and overrides the brief's "bracketed IPv6 counts as host text" — the spec's fail-closed rule binds — cost if wrong: such URIs rejected under URI constraints only.
- Ruling T9-e: cap attributes per RDN at 64 in Name::from_tlv (ParseError), and compare RDNs by sorted match keys computed once — the 16 MiB cap alone allows a single-certificate stall — cost if wrong: DNs with more than 64 attributes in one RDN are unreadable (none occur in practice).
- Ruling T10-a: the brief's verbatim test wins over my carry-forward note. A CRL whose thisUpdate is after the validation time stays usable, entries dated after the validation time don't count, and nextUpdate is checked — the brief is binding; a later CRL is authoritative for historical validation — cost if wrong: differs from OpenSSL's CRL_NOT_YET_VALID; note it for the T13 cross-check.
- Ruling T10-b: no nextUpdate → never stale, per the brief — cost: a CRL without nextUpdate is trusted indefinitely.
- Ruling T10-c: accept the fail-closed additions: a CRL carrying freshestCRL → Unsupported; an unreadable CRLDP → Unsupported; indirect CRL rejected; the anchor-target NotChecked line under BestEffort too.
- Ruling T10-d: the Revoked badge only for an actual revocation; no CRL, an unusable CRL or a stale CRL under Require → Invalid — clearer to the user — cost: badge wording only.
- Ruling T10-e: accept the new fixtures int-crlsigner.pem and int-by-signer.crl.
- Ruling SPEED: run parallel lanes in git worktrees, merged into the branch by the controller:
- Task 9 fix round 1 done (086a4d7). Rulings: IPv4-compatible ::/96 is checked against IPv4 exclusions only and never gains IPv4 permission (T9-f); quoted local parts are rejected under email constraints (T9-g, fail-closed).
- Task 10 review: spec ✅, 1 Important (I1: unbounded CRL work — 200 bogus CRLs + 8 look-alikes → 35 s), Minors 1–7. Rulings T10-a, c, d, e judged sound.
- Ruling T10-b': under Require, a CRL without nextUpdate is unusable (RFC 5280 says conforming issuers MUST include it; otherwise it can be replayed forever); under BestEffort it stays usable — overrides the brief, fail-closed — cost if wrong: such CRLs give Invalid under Require.
- Ruling T10-f: removeFromCRL in a complete CRL → that CRL is unusable for the certificate (not "Revoked").
- Ruling T10-g: accept the caps (16 CRLs per issuer, 128 signature checks, 16 signer attempts); hitting one makes the CRL "can't be used" — cost: large CRL sets become non-Valid under Require.
- Ruling T10-h: a Crl is immutable after parsing (fingerprint cached).
- Ruling T12-a: delegated OCSP responders are not themselves revocation-checked (no id-pkix-ocsp-nocheck handling), as in common clients — cost if wrong: a compromised, revoked responder key could vouch Good. Revisit in the final review.
- Ruling T12-b: "Got 1 certificate" singular is accepted.
- Ruling T9-h: O1 shape check — an unreadable SEQUENCE{SEQ,SEQ,BIT STRING} is reported as an unreadable cert/CRL/CSR (attribute certificates also get that message) — cost: wording only.
- Ruling T10-i: raise the signer depth cap 1 → 2 (the round-1 caps still bound total work; deeper chains fail closed) — cost if wrong: more work per validation, still capped.
- Ruling T12-c (SSRF): this is a desktop app and fetching is user-triggered, so the private LAN stays allowed (corporate PKI). check_url and every redirect hop refuse loopback, link-local (169.254/16, fe80::/10), unspecified and "localhost" hosts. A DNS name resolving to loopback is accepted as a residual risk. TlsRequired gets the HttpsUnsupported wording — cost if wrong: blind requests to LAN services remain possible.
- Ruling T12-d (Minor 2): a revocation in a CRL whose signature verified beats an OCSP Good, even when that CRL is otherwise Unsupported (freshestCRL); update ocsp_answers_come_first.
- Ruling T10-j: any cap hit while judging a covering CRL blocks a pass, and truncated searches are never cached. Cost: some huge legitimate CRL sets become non-Valid.
- Ruling T16-a: accept the adapted filter_narrows_list assertion (the brief's assertion contradicted its own matches_filter rule) and the multi-match test selectors.
- Ruling T15-a: "Issued by" shows the escaped full DN for now.
- Lane D fix round (a243e69): stale verdict cleared, with a Validating state; linear issuer index (16-candidate bound); Minors done; JobRunner::Threaded confirmed at app/src/app.rs:203. Ruling T16-b: the ASCII-alphanumeric name bucket key affects display only — accepted. Scoped re-review dispatched (sonnet).
- Ruling T12-e: HttpFetcher uses proxy(None) so the resolver filter checks the real target; proxy-only networks can't use "Fetch online" in M2. Document this in the README (T19) — cost: those users must download files by hand.
- Ruling T12-f: OCSP POST 3xx is reported, not followed. Accepted.
- Ruling T12-g: T12-d checks the issuer's own key only; a separately signed CRL overrules OCSP Good only via the normal path. Accepted.
- Ruling SPEED-2: I verify this small round myself, using the diff and the test names, instead of dispatching another reviewer; it goes into the final whole-branch review.
- Ruling T10-k: build_paths reports truncation; the signer search treats truncation or the depth cap as a limit (Unsupported, never cached). Also recommended: prune candidates during path building by verifying the child's signature with the candidate issuer key (cached, bounded), so key-less look-alikes can't crowd anything.
- Ruling T19-a: "3 certificates in 4 open files" — the count covers every tab, as the T16 rule says. Accepted.
- Ruling T18-a: Pending variants carry tuples. Accepted.
- Ruling T10-l: accept the narrower depth limit (dropping a non-listing CRL can only lose a pass; a blanket limit broke PKITS 4.5.3–4.5.7) — pending reviewer confirmation.
- Final whole-branch review dispatched as 2 opus reviewers in parallel (pki-core: review-final-core.diff; app/tests/docs: review-final-app.diff; base 88aeadd, head fbc5095) — Ruling SPEED-3: split by area because the trimmed diff is about 880 KB, too large for one careful read. One fix wave follows, covering both reviews' findings plus any T10 round-4 findings.
- Ruling T10-m: apply the reviewer's fix plus a three-level regression fixture. Round 5 = the last round at the cap.
- Ruling T10-n: cross-anchor revocation loss (a CRL signer must chain to the same anchor, per RFC 5280) is accepted as conformant. Document it in the README limitations — cost if wrong: a cross-certified CA's revocation is missed via the other anchor.
- Ruling T10-o: the verify-budget-as-truncation downgrade (cheap → Unsupported) is accepted, fail-closed. RSA 16k look-alike cost (seconds worst case) is parked.
- Ruling F-a (I4): validity dates show "Expires in N days" / "Expired N days ago" with a neutral icon. The green check is reserved for a Valid verdict; this overrides the plan's copy, because the spec's anti-goal binds — cost: copy differs from the plan.
- Ruling F-b (I5): keep BestEffort as the only app mode (per the spec, the scope ruling and the T17 brief). Reword the README as the review proposes — cost: none.
- Ruling F-c (OS roots purpose): OS-store roots anchor only TLS server, TLS client and Any. For code signing, email and other purposes using OS roots, the TrustAnchor check is Unsupported, with an explanation telling the user to pick a trust anchor file. Fail-closed — cost: those purposes need an anchor file.
- Ruling F-d (I2): Extracted.problems is shown in the Certificate view, the Certificates screen and the Validate screen. When the bundle's first object can't be read, Validate shows the problem, and target choice never silently skips an unreadable object without saying so.
- Ruling F-e (C1): a candidate whose key verifies the CRL but whose path isn't Valid only because of Revocation checks without `revoked` → PathUnsupported (blocks a pass, never cached). The stronger rule (any verifying-key candidate with a non-Valid path blocks a pass) is kept only if PKITS stays at 0 mismatches. Fix the wording at :717.
- Ruling F-f (C2/I1): OcspEvidence carries this_update/next_update, checked against input.time in revocation::check. A non-current answer is ignored (not Good). No nextUpdate → current only for thisUpdate ≤ time ≤ thisUpdate + 24 h (minus skew), in both modes — cost if wrong: such responders need a re-fetch daily.
- Ruling F-g (I3, T19 #4): "Fetch online…" re-asks for anything not current at the validation time; requests() counts this fetch only.
- Ruling F-h (I2): a per-validation signature cache keyed by (cert fingerprint, issuer SPKI, DSA params), with checks counted in a budget whose exhaustion is a limit (Unsupported).
- Ruling F-i: an object damaged beyond the O1 shape check (no basic SEQUENCE shape) still goes unreported — accepted and parked for M3 (it can't produce a Valid: target choice only skips it) — cost: a silently skipped blob.
- Ruling F-j: the M1 sample PKCS7_SignedData.txt now shows an honest "Reading stopped … indefinite length" problem in the Certificates view. Accepted.
- Ruling F-k: the CSR "Signature valid" keeps its green check (it is a real check result). Accepted.
- Ruling F-l: keep the narrow C1 rule (the stronger one breaks PKITS 4.4.21), using the new SignerSearch::StatusUnknown → Unsupported.
- Ruling F-m: signature budget 1024 per validation (about 3.2 s worst case at RSA-16k).
- Ruling F-n: a Revoked OCSP answer counts at any age; failed fetches are retried; a CRL without nextUpdate is re-fetched each time.
- Ruling F-o: exception to "no second fix wave". N1 is an anti-goal regression introduced by the fix wave itself, so N1 and N2 are fixed (and N3/N4, which are tiny) by resuming the core fixer in the main checkout. I verify by running the probes' equivalents as new tests and checking the diff myself; no further reviewer seat. N5 parked. Cost: a small unreviewed diff, mitigated by my diff check plus tests that fail before the fix.

## Parked for follow-up

- M4, M7, M13 (final-review Minors) and the M11 residual: a flood of same-issuer CRLs is bounded but slow.
- N5: latent reuse of a stale index after the certificate list changes.
- Task 9 N1 residual: attribute value length isn't charged against the name-comparison budget (about 10 s worst case at 16 MB; bounded, not fail-open).
- Task 12 N1 and N2: the revocation path re-spends the signature budget (bounded); no test for the step-5 half of T12-d.
- F-i: an object damaged beyond the basic SEQUENCE shape is skipped without a message.
- The exported validation report omits unreadable items.
- Certificate extraction runs on the UI thread the first time a tab is used.
- Homoglyphs and stacked combining marks in displayed names (inherent to an allowlist that keeps non-Latin scripts; compare fingerprints).
- ext.rs is about 2000 lines including tests; a split is a refactor, not a defect.
