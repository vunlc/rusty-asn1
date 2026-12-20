//! Cross-checks the keys, requests, certificates, CRLs and bundles that a
//! workspace creates against the openssl CLI, and our verdicts against
//! `openssl verify`. openssl (3.4 or later) is a test-time tool only; without
//! it the test skips.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::{DateTime, TimeZone, Utc};
use pki_core::crl::RevocationReason;
use pki_core::privkey::{KeyAlgorithm, PrivateKey};
use pki_core::spec::subject::{SubjectInput, SubjectRow};
use pki_core::spec::template::builtin_templates;
use pki_core::store::{CertSource, TrustAnchors};
use pki_core::validate::{
    PolicyInput, Purpose, RevocationMode, Status, ValidationInput, Verdict, validate,
};
use pki_core::workspace::{
    ExportFormat, IssueInput, IssueSubjectKey, ItemId, RequestInput, Workspace,
};

/// Check time: 2026-06-01T00:00:00Z.
const T: i64 = 1_780_272_000;
const HOST: &str = "good.example.test";
const PW: &str = "pw";

fn t() -> DateTime<Utc> {
    Utc.timestamp_opt(T, 0).unwrap()
}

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
    problems: Vec<String>,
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

    /// Runs openssl; a non-zero exit is a problem.
    /// Returns the output.
    fn accepts(&mut self, what: &str, args: &[&str]) -> String {
        let (ok, text) = self.try_run(args);
        println!("{what}: ok={ok}");
        if !ok {
            self.problems
                .push(format!("{what}: openssl {args:?} failed: {text}"));
        }
        text
    }

    /// A problem unless `text` has `count` certificates and contains each of `words`.
    fn expect_output(&mut self, what: &str, text: &str, count: usize, words: &[&str]) {
        let found = text.matches("BEGIN CERTIFICATE").count();
        if found != count {
            self.problems.push(format!(
                "{what}: expected {count} certificates, openssl printed {found}: {text}"
            ));
        }
        for w in words {
            if !text.contains(w) {
                self.problems
                    .push(format!("{what}: output lacks {w:?}: {text}"));
            }
        }
    }
}

fn cn(name: &str) -> SubjectInput {
    SubjectInput::Rows(vec![SubjectRow::new("CN", name)])
}

fn issue_input(
    name: &str,
    from: IssueSubjectKey,
    template: &str,
    signer: Option<ItemId>,
) -> IssueInput {
    let tpl = builtin_templates()
        .into_iter()
        .find(|x| x.name == template)
        .unwrap();
    IssueInput {
        name: name.into(),
        from,
        subject: cn(if signer.is_some() { HOST } else { name }),
        extensions: tpl.extensions,
        validity: tpl.validity,
        start: t(),
        signer,
        hash: None,
        serial: None,
    }
}

/// Our verdict on `leaf` against the CA, with the CRL required.
fn ours(ws: &Workspace, leaf: &ItemId) -> (Verdict, String) {
    let anchors = TrustAnchors::new("workspace", ws.trusted_cas());
    let pool = ws.cert_pool();
    let input = ValidationInput {
        target: ws.cert(leaf).unwrap().cert.clone(),
        anchors: &anchors,
        sources: vec![&pool as &dyn CertSource],
        crls: ws.crl_list(),
        ocsp: Vec::new(),
        time: t(),
        purpose: Purpose::TlsServer,
        hostname: Some(HOST.to_string()),
        revocation: RevocationMode::Require,
        policy: PolicyInput::default(),
    };
    let result = validate(&input);
    let failed: Vec<String> = result
        .certs
        .iter()
        .flat_map(|r| &r.checks)
        .filter(|c| c.status == Status::Fail)
        .map(|c| format!("{:?}: {}", c.kind, c.explanation))
        .collect();
    (result.verdict, failed.join(" | "))
}

#[test]
fn agrees_with_openssl_on_generated_artifacts() {
    let Some(bin) = openssl() else {
        println!("skipping openssl cross-check: OpenSSL 3.4 or later not found");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let (mut ws, notices) = Workspace::open(dir.path()).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let mut tool = Tool {
        bin: &bin,
        dir: out.path(),
        problems: Vec::new(),
    };

    // The CA: a P-384 self-signed certificate from the CA built-in.
    let ca_key = ws
        .add_key("ca", PrivateKey::generate(KeyAlgorithm::P384).unwrap(), t())
        .unwrap();
    let ca = ws
        .issue(
            &issue_input("Test CA", IssueSubjectKey::Key(ca_key), "CA", None),
            t(),
        )
        .unwrap();

    // A leaf and a request per key type; RSA only at 2048 bits, for time.
    let types = [
        ("rsa", KeyAlgorithm::Rsa(2048)),
        ("p256", KeyAlgorithm::P256),
        ("p384", KeyAlgorithm::P384),
        ("p521", KeyAlgorithm::P521),
        ("k256", KeyAlgorithm::Secp256k1),
        ("ed25519", KeyAlgorithm::Ed25519),
    ];
    let tls_server = builtin_templates()
        .into_iter()
        .find(|x| x.name == "TLS server")
        .unwrap();
    let mut keys = vec![("ca", ca_key)];
    let mut leaves = Vec::new();
    let mut requests = Vec::new();
    for (name, alg) in types {
        let key = ws
            .add_key(name, PrivateKey::generate(alg).unwrap(), t())
            .unwrap();
        let leaf = ws
            .issue(
                &issue_input(
                    &format!("{name}-leaf"),
                    IssueSubjectKey::Key(key),
                    "TLS server",
                    Some(ca),
                ),
                t(),
            )
            .unwrap();
        let csr = ws
            .create_request(
                &RequestInput {
                    name: format!("{name}-csr"),
                    key,
                    subject: cn(HOST),
                    extensions: tls_server.extensions.clone(),
                    hash: None,
                },
                t(),
            )
            .unwrap();
        keys.push((name, key));
        leaves.push((name, leaf));
        requests.push((name, csr));
    }

    // Revoke the RSA leaf and publish a CRL.
    let rsa_leaf = leaves[0].1;
    ws.revoke(&rsa_leaf, RevocationReason::KeyCompromise, t())
        .unwrap();
    let crl = ws.generate_crl(&ca, 30, None, t()).unwrap();

    // Everything is exported to files.
    let write = |file: String, id: &ItemId, format: ExportFormat, password: Option<&str>| {
        let bytes = ws.export(id, format, password).unwrap();
        std::fs::write(out.path().join(file), bytes).unwrap();
    };
    for (name, key) in &keys {
        write(format!("{name}.key.pem"), key, ExportFormat::KeyPem, None);
    }
    write(
        "p256.enc.pem".into(),
        &keys[2].1,
        ExportFormat::KeyEncrypted,
        Some(PW),
    );
    write("ca.pem".into(), &ca, ExportFormat::Pem, None);
    for (name, leaf) in &leaves {
        write(format!("{name}-leaf.pem"), leaf, ExportFormat::Pem, None);
    }
    for (name, csr) in &requests {
        write(format!("{name}-csr.pem"), csr, ExportFormat::Pem, None);
    }
    write("crl.pem".into(), &crl, ExportFormat::Pem, None);
    let p256_leaf = leaves[1].1;
    write(
        "leaf.p12".into(),
        &p256_leaf,
        ExportFormat::Pkcs12 { legacy: false },
        Some(PW),
    );
    write(
        "legacy.p12".into(),
        &p256_leaf,
        ExportFormat::Pkcs12 { legacy: true },
        Some(PW),
    );
    write("chain.p7b".into(), &p256_leaf, ExportFormat::Pkcs7, None);

    // Keys.
    for (name, _) in &keys {
        let file = format!("{name}.key.pem");
        tool.accepts(&file, &["pkey", "-in", &file, "-noout"]);
    }
    tool.accepts(
        "p256.enc.pem",
        &[
            "pkey",
            "-in",
            "p256.enc.pem",
            "-passin",
            "pass:pw",
            "-noout",
        ],
    );
    // Requests.
    for (name, _) in &requests {
        let file = format!("{name}-csr.pem");
        tool.accepts(&file, &["req", "-verify", "-noout", "-in", &file]);
    }
    // Leaves: openssl and we agree on every one.
    let attime = T.to_string();
    for (name, leaf) in &leaves {
        let file = format!("{name}-leaf.pem");
        let revoked = *name == "rsa";
        let (ok, text) = tool.try_run(&[
            "verify",
            "-attime",
            &attime,
            "-purpose",
            "sslserver",
            "-verify_hostname",
            HOST,
            "-crl_check",
            "-CRLfile",
            "crl.pem",
            "-CAfile",
            "ca.pem",
            &file,
        ]);
        let (verdict, why) = ours(&ws, leaf);
        println!("{file}: openssl ok={ok}, ours {verdict:?} {why}");
        if ok == revoked {
            tool.problems.push(format!(
                "{file}: openssl ok={ok} but revoked={revoked}: {text}"
            ));
        }
        // It must fail because it is revoked, not for another reason.
        if revoked && !text.contains("certificate revoked") {
            tool.problems
                .push(format!("{file}: expected \"certificate revoked\": {text}"));
        }
        if (verdict == Verdict::Valid) != ok {
            tool.problems.push(format!(
                "{file}: disagreement, ours {verdict:?} ({why}) but openssl ok={ok}: {text}"
            ));
        }
        {
            // Without the CRL options, as the plain TLS server check; the
            // revoked leaf is fine here too.
            tool.accepts(
                &format!("{file} (no CRL)"),
                &[
                    "verify",
                    "-attime",
                    &attime,
                    "-purpose",
                    "sslserver",
                    "-verify_hostname",
                    HOST,
                    "-CAfile",
                    "ca.pem",
                    &file,
                ],
            );
        }
    }
    // The CRL, the bundles.
    tool.accepts(
        "crl.pem",
        &[
            "crl", "-in", "crl.pem", "-CAfile", "ca.pem", "-verify", "-noout",
        ],
    );
    for file in ["leaf.p12", "legacy.p12"] {
        let text = tool.accepts(
            file,
            &["pkcs12", "-in", file, "-passin", "pass:pw", "-noenc"],
        );
        // The key, the leaf and the CA.
        tool.expect_output(
            file,
            &text,
            2,
            &["PRIVATE KEY", "good.example.test", "Test CA"],
        );
    }
    let text = tool.accepts(
        "chain.p7b",
        &[
            "pkcs7",
            "-inform",
            "DER",
            "-in",
            "chain.p7b",
            "-print_certs",
        ],
    );
    tool.expect_output("chain.p7b", &text, 2, &["good.example.test", "Test CA"]);
    assert!(
        tool.problems.is_empty(),
        "openssl cross-check problems:\n{}",
        tool.problems.join("\n")
    );
}
