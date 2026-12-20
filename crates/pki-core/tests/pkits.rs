//! NIST PKITS: every case in `tests/data/pkits/cases.tsv`, run against the validator.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use const_oid::ObjectIdentifier;
use pki_core::cert::Certificate;
use pki_core::crl::Crl;
use pki_core::store::{CertPool, CertSource, TrustAnchors};
use pki_core::validate::{
    PolicyInput, Purpose, RevocationMode, Status, ValidationInput, Verdict, validate,
};

/// Rows whose result differs from the expectation in `cases.tsv`, as
/// `"{id} [{settings}]"`. The test asserts this is exactly the set of
/// non-critical mismatches, so fixing the validator means deleting entries.
/// A false Valid is never listed here: it always fails the test.
const KNOWN_MISMATCHES: &[&str] = &[
    // The parser rejects a signature BIT STRING with unused bits, so the
    // case can't be validated at all (see KNOWN_PARSE_FAILURES).
    "4.1.2 [-]",
    "4.1.6 [-]",
    "4.4.4 [-]",
    // The CRL's signing key belongs to the self-issued sibling of a CA in the
    // path (same subject, different key); the CRL signer search misses it.
    "4.6.17 [-]",
    "4.9.6 [-]",
    "4.12.7 [-]",
    "4.12.9 [-]",
    // Reported Invalid ("Uses Policy mappings") where PKITS says valid.
    "4.11.7 [-]",
];

const POLICY_1: &str = "2.16.840.1.101.3.2.1.48.1";
const POLICY_2: &str = "2.16.840.1.101.3.2.1.48.2";

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/pkits")
}

fn read_cert(name: &str) -> Result<Arc<Certificate>, String> {
    let path = data_dir().join("certs").join(name);
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Certificate::from_der(&der)
        .map(Arc::new)
        .map_err(|e| format!("{name}: {e}"))
}

fn read_crl(name: &str) -> Result<Arc<Crl>, String> {
    let path = data_dir().join("crls").join(name);
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Crl::from_der(&der)
        .map(Arc::new)
        .map_err(|e| format!("{name}: {e}"))
}

fn policy(settings: &str) -> PolicyInput {
    let mut input = PolicyInput::default();
    if settings == "-" {
        return input;
    }
    for part in settings.split(',') {
        match part {
            "explicit" => input.initial_explicit_policy = true,
            "p1" => input.initial_policy_set = Some(vec![POLICY_1.parse().unwrap()]),
            "p2" => input.initial_policy_set = Some(vec![POLICY_2.parse().unwrap()]),
            "p1+p2" => {
                let set: Vec<ObjectIdentifier> =
                    vec![POLICY_1.parse().unwrap(), POLICY_2.parse().unwrap()];
                input.initial_policy_set = Some(set);
            }
            other => panic!("unknown PKITS setting {other:?}"),
        }
    }
    input
}

/// The verdict (`None` when a file of the case doesn't parse, so nothing can be
/// validated) plus the first Fail/Unsupported explanation, for the report.
fn run(settings: &str, files: &str) -> (Option<Verdict>, String) {
    match run_parsed(settings, files) {
        Ok((verdict, why)) => (Some(verdict), why),
        Err(parse_error) => (None, format!("parse error: {parse_error}")),
    }
}

fn run_parsed(settings: &str, files: &str) -> Result<(Verdict, String), String> {
    let (crt, crl): (Vec<&str>, Vec<&str>) = files.split(' ').partition(|f| f.ends_with(".crt"));
    let target = read_cert(crt.last().expect("a case lists at least one certificate"))?;
    let pool = CertPool::new(
        "PKITS",
        crt[..crt.len() - 1]
            .iter()
            .map(|n| read_cert(n))
            .collect::<Result<_, _>>()?,
    );
    let anchors = TrustAnchors::new(
        "PKITS trust anchor",
        vec![read_cert("TrustAnchorRootCertificate.crt")?],
    );
    let mut crls = vec![read_crl("TrustAnchorRootCRL.crl")?];
    for n in &crl {
        crls.push(read_crl(n)?);
    }
    let input = ValidationInput {
        target,
        anchors: &anchors,
        sources: vec![&pool as &dyn CertSource],
        crls,
        ocsp: Vec::new(),
        time: Utc.with_ymd_and_hms(2020, 6, 1, 0, 0, 0).unwrap(),
        purpose: Purpose::Any,
        hostname: None,
        revocation: RevocationMode::Require,
        policy: policy(settings),
    };
    let result = validate(&input);
    let why = result
        .certs
        .iter()
        .flat_map(|r| &r.checks)
        .find(|c| matches!(c.status, Status::Fail | Status::Unsupported))
        .map(|c| c.explanation.clone())
        .unwrap_or_else(|| "no failing check".to_string());
    Ok((result.verdict, why))
}

fn accepts(expect: &str, verdict: Verdict) -> bool {
    match expect {
        "pass" => verdict == Verdict::Valid,
        "fail" => verdict == Verdict::Invalid,
        "unsupported" => verdict == Verdict::Unsupported,
        "not_valid" => matches!(verdict, Verdict::Invalid | Verdict::Unsupported),
        other => panic!("unknown expectation {other:?}"),
    }
}

#[test]
fn pkits_all_cases() {
    let tsv = std::fs::read_to_string(data_dir().join("cases.tsv")).unwrap();
    let mut rows = 0;
    let mut critical = Vec::new();
    let mut known_seen = BTreeSet::new();
    let mut other = Vec::new();
    for line in tsv.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 4, "malformed row: {line}");
        let (id, settings, expect, files) = (f[0], f[1], f[2], f[3]);
        rows += 1;
        let (verdict, why) = run(settings, files);
        if verdict.is_some_and(|v| accepts(expect, v)) {
            continue;
        }
        let key = format!("{id} [{settings}]");
        let msg = format!("{key} expected {expect}, got {verdict:?}: {why}");
        if verdict == Some(Verdict::Valid) {
            // PKITS says this must not validate: a false Valid is never "known".
            critical.push(format!("CRITICAL false Valid: {msg}"));
        } else {
            known_seen.insert(key.clone());
            if !KNOWN_MISMATCHES.contains(&key.as_str()) {
                other.push(msg);
            } else {
                println!("known mismatch: {msg}");
            }
        }
    }
    assert_eq!(rows, 241, "every PKITS row must run");
    let known: BTreeSet<String> = KNOWN_MISMATCHES.iter().map(|s| s.to_string()).collect();
    let stale: Vec<_> = known.difference(&known_seen).collect();
    assert!(
        critical.is_empty() && other.is_empty() && stale.is_empty(),
        "PKITS mismatches:\n{}\nunexpected:\n{}\nstale KNOWN_MISMATCHES entries: {stale:?}",
        critical.join("\n"),
        other.join("\n"),
    );
}

/// Files the parser rejects although they are well-formed PKITS data. Same
/// contract as `KNOWN_MISMATCHES`: the test asserts this is exactly the set of
/// parse failures.
const KNOWN_PARSE_FAILURES: &[&str] = &[
    "certs/BadSignedCACert.crt",
    "certs/InvalidDSASignatureTest6EE.crt",
    "crls/BadCRLSignatureCACRL.crl",
];

#[test]
fn pkits_all_files_parse() {
    let mut failures = BTreeSet::new();
    let mut count = (0, 0);
    for entry in std::fs::read_dir(data_dir().join("certs")).unwrap() {
        let path = entry.unwrap().path();
        let der = std::fs::read(&path).unwrap();
        count.0 += 1;
        if let Err(e) = Certificate::from_der(&der) {
            failures.insert(format!(
                "certs/{}: {e}",
                path.file_name().unwrap().to_string_lossy()
            ));
        }
    }
    for entry in std::fs::read_dir(data_dir().join("crls")).unwrap() {
        let path = entry.unwrap().path();
        let der = std::fs::read(&path).unwrap();
        count.1 += 1;
        if let Err(e) = Crl::from_der(&der) {
            failures.insert(format!(
                "crls/{}: {e}",
                path.file_name().unwrap().to_string_lossy()
            ));
        }
    }
    assert_eq!(count, (405, 173));
    let known: BTreeSet<String> = KNOWN_PARSE_FAILURES.iter().map(|s| s.to_string()).collect();
    let names = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter()
            .map(|s| s.split(": ").next().unwrap().to_string())
            .collect()
    };
    assert_eq!(names(&failures), known, "parse failures: {failures:#?}");
}
