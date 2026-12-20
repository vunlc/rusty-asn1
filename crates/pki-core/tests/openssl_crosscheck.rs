//! Cross-checks our verdicts against `openssl verify` on chains generated at
//! test time. openssl (3.4 or later) is a test-time tool only; without it the
//! test skips.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use pki_core::cert::Certificate;
use pki_core::crl::Crl;
use pki_core::store::{CertPool, CertSource, TrustAnchors};
use pki_core::validate::{
    CheckKind, PolicyInput, Purpose, RevocationMode, Status, ValidationInput, ValidationResult,
    Verdict, validate,
};

/// Check time: 2026-06-01T00:00:00Z.
const T: i64 = 1_780_272_000;

/// Scenarios where we and openssl are known to disagree, each with the reason.
/// Other known differences, which no scenario generates yet: openssl's stricter
/// RSA signature length (== k) and PSS salt-equality rules.
const ALLOWED_DISAGREEMENTS: &[(&str, &str)] = &[(
    "crl_issued_after_time",
    "we use a CRL issued after the validation time; openssl says CRL_NOT_YET_VALID",
)];

fn openssl() -> Option<PathBuf> {
    // An explicit $OPENSSL is used as given, with no fallback.
    let candidates = match std::env::var("OPENSSL") {
        Ok(p) => vec![PathBuf::from(p)],
        Err(_) => vec![
            PathBuf::from("/opt/homebrew/bin/openssl"),
            PathBuf::from("openssl"),
        ],
    };
    candidates.into_iter().find(|c| {
        let Ok(out) = Command::new(c).arg("version").stdin(Stdio::null()).output() else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut words = text.split_whitespace();
        if words.next() != Some("OpenSSL") {
            return false;
        }
        let v: Vec<u32> = words
            .next()
            .unwrap_or("")
            .split('.')
            .map(|n| n.parse().unwrap_or(0))
            .collect();
        v.len() >= 2 && (v[0], v[1]) >= (3, 4)
    })
}

struct Tool<'a> {
    bin: &'a Path,
    dir: &'a Path,
}

impl Tool<'_> {
    fn try_run(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(self.bin)
            .args(args)
            .current_dir(self.dir)
            .stdin(Stdio::null())
            .output()
            .expect("run openssl");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text.trim().to_string())
    }

    fn run(&self, args: &[&str]) {
        let (ok, text) = self.try_run(args);
        assert!(ok, "openssl {args:?} failed: {text}");
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn key(&self, name: &str, ec: bool) {
        if ec {
            self.run(&[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                &format!("{name}.key"),
            ]);
        } else {
            self.run(&[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                &format!("{name}.key"),
            ]);
        }
    }

    /// A CA directory (database, serial, crlnumber, config) named `name`.
    fn ca_setup(&self, name: &str) {
        self.write(&format!("{name}.db"), "");
        self.write(&format!("{name}.serial"), "01\n");
        self.write(&format!("{name}.crlnumber"), "01\n");
        self.write(
            &format!("{name}.cnf"),
            &format!(
                "[ca]\ndefault_ca = CA\n[CA]\ndatabase = {name}.db\nnew_certs_dir = .\n\
                 serial = {name}.serial\ncrlnumber = {name}.crlnumber\ndefault_md = sha256\n\
                 policy = pol\nunique_subject = no\n[pol]\ncommonName = optional\n"
            ),
        );
    }

    /// Self-signed CA certificate `name`.pem with subject CN `cn`.
    fn self_signed(&self, name: &str, cn: &str, ec: bool, ext: &str) {
        self.key(name, ec);
        self.write(&format!("{name}.ext"), ext);
        self.run(&[
            "req",
            "-x509",
            "-new",
            "-key",
            &format!("{name}.key"),
            "-subj",
            &format!("/CN={cn}"),
            "-not_before",
            "20250101000000Z",
            "-not_after",
            "20350101000000Z",
            "-config",
            "req.cnf",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            &format!("{name}.pem"),
        ]);
    }

    /// Issues `name`.pem for CN `cn` from CA `ca`, with `ext` as its extensions.
    fn issue(&self, ca: &str, name: &str, cn: &str, ext: &str, not_after: &str) {
        self.key(name, true);
        self.write(&format!("{name}.ext"), ext);
        self.run(&[
            "req",
            "-new",
            "-key",
            &format!("{name}.key"),
            "-subj",
            &format!("/CN={cn}"),
            "-config",
            "req.cnf",
            "-out",
            &format!("{name}.csr"),
        ]);
        self.run(&[
            "ca",
            "-batch",
            "-notext",
            "-config",
            &format!("{ca}.cnf"),
            "-cert",
            &format!("{ca}.pem"),
            "-keyfile",
            &format!("{ca}.key"),
            "-in",
            &format!("{name}.csr"),
            "-out",
            &format!("{name}.pem"),
            "-startdate",
            "20250101000000Z",
            "-enddate",
            not_after,
            "-extfile",
            &format!("{name}.ext"),
        ]);
    }

    fn crl(&self, ca: &str, last_update: &str) {
        self.run(&[
            "ca",
            "-gencrl",
            "-config",
            &format!("{ca}.cnf"),
            "-cert",
            &format!("{ca}.pem"),
            "-keyfile",
            &format!("{ca}.key"),
            "-crl_lastupdate",
            last_update,
            "-crl_nextupdate",
            "20300101000000Z",
            "-out",
            &format!("{ca}.crl.pem"),
        ]);
    }

    /// Marks `name`.pem revoked at 2026-01-01 (before the check time).
    fn revoke(&self, ca: &str, name: &str) {
        self.run(&[
            "ca",
            "-config",
            &format!("{ca}.cnf"),
            "-cert",
            &format!("{ca}.pem"),
            "-keyfile",
            &format!("{ca}.key"),
            "-revoke",
            &format!("{name}.pem"),
        ]);
        let db = self.dir.join(format!("{ca}.db"));
        let text = std::fs::read_to_string(&db).unwrap();
        let fixed: Vec<String> = text
            .lines()
            .map(|line| {
                let mut f: Vec<String> = line.split('\t').map(String::from).collect();
                if f[0] == "R" {
                    f[2] = "260101000000Z".to_string();
                }
                f.join("\t")
            })
            .collect();
        std::fs::write(&db, fixed.join("\n") + "\n").unwrap();
    }

    fn der(&self, file: &str, kind: &str) -> Vec<u8> {
        let (ok, _) = self.try_run(&[kind, "-in", file, "-outform", "DER", "-out", "tmp.der"]);
        assert!(ok, "convert {file}");
        std::fs::read(self.dir.join("tmp.der")).unwrap()
    }
}

struct Scenario {
    name: &'static str,
    host: &'static str,
    expected: Verdict,
    /// For a failing scenario, the kinds of check allowed to fail (at least one
    /// must): the scenario fails for the reason it was built for, not another.
    fails: &'static [CheckKind],
    /// Words a failing check's explanation must contain, if any.
    explains: Option<&'static str>,
}

/// Why `result` doesn't fail the way `s` says it should, if it doesn't.
fn wrong_reason(s: &Scenario, result: &ValidationResult) -> Option<String> {
    let failed: Vec<_> = result
        .certs
        .iter()
        .flat_map(|r| &r.checks)
        .filter(|c| c.status == Status::Fail)
        .collect();
    let listed: Vec<String> = failed
        .iter()
        .map(|c| format!("{:?}: {}", c.kind, c.explanation))
        .collect();
    if s.fails.is_empty() {
        return (!failed.is_empty()).then(|| format!("unexpected failures {listed:?}"));
    }
    if failed.is_empty() || failed.iter().any(|c| !s.fails.contains(&c.kind)) {
        return Some(format!(
            "expected only {:?} to fail, got {listed:?}",
            s.fails
        ));
    }
    if s.fails == [CheckKind::Revocation] && !failed.iter().any(|c| c.revoked) {
        return Some(format!("expected a revocation, got {listed:?}"));
    }
    match s.explains {
        Some(words) if !failed.iter().any(|c| c.explanation.contains(words)) => Some(format!(
            "expected a failure explained with {words:?}, got {listed:?}"
        )),
        _ => None,
    }
}

const CA_EXT: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
const INT_EXT: &str =
    "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n";
const SUB_EXT: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
const LEAF_EXT: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                        extendedKeyUsage=serverAuth\nsubjectAltName=DNS:good.example.test\n";
const LEAF_CLIENT_EXT: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                               extendedKeyUsage=clientAuth\nsubjectAltName=DNS:good.example.test\n";

const GOOD_END: &str = "20350101000000Z";

/// Builds the scenario's files in `t.dir`; returns (leaf file, untrusted files, CRL files).
fn build(t: &Tool, name: &str) -> (String, Vec<String>, Vec<String>) {
    t.write(
        "req.cnf",
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=unused\n",
    );
    t.ca_setup("root");
    t.self_signed("root", "Test Root", false, CA_EXT);
    t.ca_setup("inter");
    t.issue("root", "inter", "Test Intermediate", INT_EXT, GOOD_END);
    t.crl("root", "20260101000000Z");
    let mut untrusted = vec!["inter.pem".to_string()];
    let leaf_end = if name == "expired" {
        "20260101000000Z"
    } else {
        GOOD_END
    };
    let mut crls = vec!["root.crl.pem".to_string()];
    match name {
        "wrong_issuer" => {
            // A different key under the intermediate's subject name.
            t.ca_setup("rogue");
            t.self_signed("rogue", "Test Intermediate", true, CA_EXT);
            t.issue("rogue", "leaf", "good.example.test", LEAF_EXT, leaf_end);
            t.crl("inter", "20260101000000Z");
        }
        "pathlen" => {
            t.ca_setup("sub");
            t.issue("inter", "sub", "Test Sub CA", SUB_EXT, GOOD_END);
            t.issue("sub", "leaf", "good.example.test", LEAF_EXT, leaf_end);
            t.crl("inter", "20260101000000Z");
            t.crl("sub", "20260101000000Z");
            untrusted.push("sub.pem".into());
            crls.push("sub.crl.pem".into());
        }
        _ => {
            let ext = if name == "wrong_eku" {
                LEAF_CLIENT_EXT
            } else {
                LEAF_EXT
            };
            t.issue("inter", "leaf", "good.example.test", ext, leaf_end);
            if name == "revoked" {
                t.revoke("inter", "leaf");
            }
            let last = if name == "crl_issued_after_time" {
                "20261201000000Z"
            } else {
                "20260101000000Z"
            };
            t.crl("inter", last);
        }
    }
    crls.push("inter.crl.pem".into());
    ("leaf.pem".into(), untrusted, crls)
}

fn ours(
    t: &Tool,
    leaf: &str,
    untrusted: &[String],
    crls: &[String],
    host: &str,
) -> ValidationResult {
    let cert = |f: &str| Arc::new(Certificate::from_der(&t.der(f, "x509")).expect("parse cert"));
    let anchors = TrustAnchors::new("root", vec![cert("root.pem")]);
    let pool = CertPool::new("pool", untrusted.iter().map(|f| cert(f)).collect());
    let input = ValidationInput {
        target: cert(leaf),
        anchors: &anchors,
        sources: vec![&pool as &dyn CertSource],
        crls: crls
            .iter()
            .map(|f| Arc::new(Crl::from_der(&t.der(f, "crl")).expect("parse crl")))
            .collect(),
        ocsp: Vec::new(),
        time: Utc.timestamp_opt(T, 0).unwrap(),
        purpose: Purpose::TlsServer,
        hostname: Some(host.to_string()),
        revocation: RevocationMode::Require,
        policy: PolicyInput::default(),
    };
    validate(&input)
}

#[test]
fn agrees_with_openssl_verify() {
    let Some(bin) = openssl() else {
        println!("skipping openssl cross-check: OpenSSL 3.4 or later not found");
        return;
    };
    let scenarios = [
        Scenario {
            name: "good",
            host: "good.example.test",
            expected: Verdict::Valid,
            fails: &[],
            explains: None,
        },
        Scenario {
            name: "expired",
            host: "good.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::Validity],
            explains: None,
        },
        Scenario {
            name: "wrong_issuer",
            host: "good.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::Issuer, CheckKind::Signature],
            explains: None,
        },
        Scenario {
            name: "revoked",
            host: "good.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::Revocation],
            explains: None,
        },
        Scenario {
            name: "pathlen",
            host: "good.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::PathLength],
            explains: Some("pathLenConstraint 0 but issues another CA"),
        },
        Scenario {
            name: "wrong_eku",
            host: "good.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::ExtendedKeyUsage],
            explains: None,
        },
        Scenario {
            name: "hostname",
            host: "other.example.test",
            expected: Verdict::Invalid,
            fails: &[CheckKind::Hostname],
            explains: None,
        },
        // Ours uses a CRL issued after the check time; openssl rejects it.
        Scenario {
            name: "crl_issued_after_time",
            host: "good.example.test",
            expected: Verdict::Valid,
            fails: &[],
            explains: None,
        },
    ];
    let mut problems = Vec::new();
    for s in &scenarios {
        let dir = tempfile::tempdir().unwrap();
        let t = Tool {
            bin: &bin,
            dir: dir.path(),
        };
        let (leaf, untrusted, crls) = build(&t, s.name);
        // Bundle every CRL into one PEM file for -CRLfile.
        let bundle: String = crls
            .iter()
            .map(|f| std::fs::read_to_string(dir.path().join(f)).unwrap())
            .collect();
        t.write("crls.pem", &bundle);
        let inter_bundle: String = untrusted
            .iter()
            .map(|f| std::fs::read_to_string(dir.path().join(f)).unwrap())
            .collect();
        t.write("untrusted.pem", &inter_bundle);
        let attime = T.to_string();
        let (ok, text) = t.try_run(&[
            "verify",
            "-attime",
            &attime,
            "-purpose",
            "sslserver",
            "-verify_hostname",
            s.host,
            "-crl_check_all",
            "-CRLfile",
            "crls.pem",
            "-CAfile",
            "root.pem",
            "-untrusted",
            "untrusted.pem",
            &leaf,
        ]);
        let result = ours(&t, &leaf, &untrusted, &crls, s.host);
        let got = result.verdict;
        let allowed = ALLOWED_DISAGREEMENTS.iter().find(|(n, _)| *n == s.name);
        println!(
            "{}: ours {got:?}, openssl ok={ok} ({})",
            s.name,
            text.replace('\n', " | ")
        );
        if got != s.expected {
            problems.push(format!(
                "{}: expected {:?}, ours {got:?} (openssl: {text})",
                s.name, s.expected
            ));
        }
        if let Some(why) = wrong_reason(s, &result) {
            problems.push(format!("{}: {why}", s.name));
        }
        let agree = (got == Verdict::Valid) == ok;
        match (agree, allowed) {
            (false, None) => problems.push(format!(
                "{}: disagreement, ours {got:?} but openssl ok={ok}: {text}",
                s.name
            )),
            (true, Some((_, why))) => problems.push(format!(
                "{}: allowlisted disagreement ({why}) no longer occurs; remove it",
                s.name
            )),
            _ => {}
        }
    }
    assert!(
        problems.is_empty(),
        "cross-check problems:\n{}",
        problems.join("\n")
    );
}
