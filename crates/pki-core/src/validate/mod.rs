//! Certificate path validation: inputs, per-certificate checks, verdicts.
//!
//! Validation fails closed. A failed check makes the verdict `Invalid`; a
//! check Rusty ASN.1 can't perform makes it `Unsupported`; only a path where
//! every check passed (or was deliberately not checked) is `Valid`.

pub mod names;
pub mod path;
pub mod policy;
pub mod revocation;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use const_oid::ObjectIdentifier;

use crate::build::{BuildOptions, CandidatePath, build_paths_with};
use crate::cert::Certificate;
use crate::crl::Crl;
use crate::oids;
use crate::store::{CertSource, TrustAnchors};

/// What the target certificate is being validated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    TlsServer,
    TlsClient,
    CodeSigning,
    Email,
    Any,
}

impl Purpose {
    pub const ALL: [Purpose; 5] = [
        Purpose::TlsServer,
        Purpose::TlsClient,
        Purpose::CodeSigning,
        Purpose::Email,
        Purpose::Any,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Purpose::TlsServer => "TLS server",
            Purpose::TlsClient => "TLS client",
            Purpose::CodeSigning => "Code signing",
            Purpose::Email => "Email",
            Purpose::Any => "Any purpose",
        }
    }

    /// A stable identifier for settings files.
    pub fn id(self) -> &'static str {
        match self {
            Purpose::TlsServer => "tls-server",
            Purpose::TlsClient => "tls-client",
            Purpose::CodeSigning => "code-signing",
            Purpose::Email => "email",
            Purpose::Any => "any",
        }
    }

    pub fn from_id(id: &str) -> Option<Purpose> {
        Purpose::ALL.into_iter().find(|p| p.id() == id)
    }

    /// Whether validating for this purpose checks a hostname (TLS server
    /// only); for the others any hostname given is ignored.
    pub fn uses_hostname(self) -> bool {
        self == Purpose::TlsServer
    }

    /// The extended key usage that grants this purpose; `None` for `Any`.
    pub(crate) fn eku(self) -> Option<ObjectIdentifier> {
        match self {
            Purpose::TlsServer => Some(oids::EKU_SERVER_AUTH),
            Purpose::TlsClient => Some(oids::EKU_CLIENT_AUTH),
            Purpose::CodeSigning => Some(oids::EKU_CODE_SIGNING),
            Purpose::Email => Some(oids::EKU_EMAIL_PROTECTION),
            Purpose::Any => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationMode {
    Off,
    BestEffort,
    Require,
}

/// The RFC 5280 §6.1.1 policy inputs. `initial_policy_set: None` means any policy.
#[derive(Debug, Clone, Default)]
pub struct PolicyInput {
    pub initial_policy_set: Option<Vec<ObjectIdentifier>>,
    pub initial_explicit_policy: bool,
}

/// An OCSP answer fetched for one certificate (matched by SHA-256), checked
/// against one issuer. It counts only on a path where that issuer's key
/// (`issuer_spki_sha256`, the SHA-256 of its SubjectPublicKeyInfo DER) is the
/// key above the certificate.
#[derive(Debug, Clone)]
pub struct OcspEvidence {
    pub url: String,
    pub cert_sha256: [u8; 32],
    pub issuer_spki_sha256: [u8; 32],
    /// An `Err` text is shown as it is (control characters aside), so any
    /// URL or name in it must already be escaped, as `FetchError` does.
    pub outcome: Result<crate::ocsp::OcspStatus, String>,
    /// The answer's thisUpdate; `None` when there is no answer (an `Err`
    /// outcome).
    pub this_update: Option<DateTime<Utc>>,
    /// The answer's nextUpdate, if it has one.
    pub next_update: Option<DateTime<Utc>>,
}

impl OcspEvidence {
    /// Whether the answer is current at `time` (with the same clock skew as
    /// when it was checked). An answer without nextUpdate is current for a
    /// day after its thisUpdate; no answer is never current.
    pub fn is_current_at(&self, time: DateTime<Utc>) -> bool {
        self.this_update
            .is_some_and(|t| crate::ocsp::is_current(t, self.next_update, time))
    }
}

/// Everything one validation needs. The time is always explicit.
pub struct ValidationInput<'a> {
    pub target: Arc<Certificate>,
    pub anchors: &'a TrustAnchors,
    pub sources: Vec<&'a dyn CertSource>,
    pub crls: Vec<Arc<Crl>>,
    pub ocsp: Vec<OcspEvidence>,
    pub time: DateTime<Utc>,
    pub purpose: Purpose,
    pub hostname: Option<String>,
    pub revocation: RevocationMode,
    pub policy: PolicyInput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Unsupported,
    NotChecked,
}

/// The kinds of check, in the order they are listed within a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    Issuer,
    Validity,
    Signature,
    BasicConstraints,
    PathLength,
    KeyUsage,
    ExtendedKeyUsage,
    Hostname,
    NameConstraints,
    Policies,
    CriticalExtensions,
    Revocation,
    TrustAnchor,
}

impl CheckKind {
    pub fn label(self) -> &'static str {
        match self {
            CheckKind::Issuer => "Issuer",
            CheckKind::Validity => "Validity",
            CheckKind::Signature => "Signature",
            CheckKind::BasicConstraints => "Basic constraints",
            CheckKind::PathLength => "Path length",
            CheckKind::KeyUsage => "Key usage",
            CheckKind::ExtendedKeyUsage => "Extended key usage",
            CheckKind::Hostname => "Hostname",
            CheckKind::NameConstraints => "Name constraints",
            CheckKind::Policies => "Policies",
            CheckKind::CriticalExtensions => "Critical extensions",
            CheckKind::Revocation => "Revocation",
            CheckKind::TrustAnchor => "Trust anchor",
        }
    }
}

/// One check on one certificate, explained in a full sentence.
#[derive(Debug, Clone)]
pub struct Check {
    pub kind: CheckKind,
    pub status: Status,
    pub explanation: String,
    /// Set only on a failed revocation check where a CRL or OCSP responder
    /// says the certificate is revoked; it drives the Revoked badge.
    pub revoked: bool,
    /// Set only on a revocation check that more or fresher evidence could
    /// settle: no CRL was found or covers the certificate (Not checked, or a
    /// failure under `Require`), or none of those on hand can be used (stale,
    /// badly signed, …). "Fetch online…" looks for evidence then.
    pub missing_evidence: bool,
}

impl Check {
    pub(crate) fn new(kind: CheckKind, status: Status, explanation: impl Into<String>) -> Check {
        Check {
            kind,
            status,
            explanation: explanation.into(),
            revoked: false,
            missing_evidence: false,
        }
    }

    /// A failed revocation check: the certificate is revoked.
    pub(crate) fn revoked(explanation: impl Into<String>) -> Check {
        Check {
            revoked: true,
            ..Check::new(CheckKind::Revocation, Status::Fail, explanation)
        }
    }
}

/// How a certificate is linked to the certificate above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatus {
    SignatureVerified,
    SignatureInvalid,
    SignatureUnsupported,
    IssuerNotFound,
}

impl LinkStatus {
    pub fn label(self) -> &'static str {
        match self {
            LinkStatus::SignatureVerified => "Signature verified",
            LinkStatus::SignatureInvalid => "Signature doesn't verify",
            LinkStatus::SignatureUnsupported => "Signature can't be checked",
            LinkStatus::IssuerNotFound => "Issuer not found",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            LinkStatus::SignatureVerified => "chain",
            _ => "chain-broken",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertBadge {
    Trusted,
    Valid,
    Expired,
    NotYetValid,
    Revoked,
    Invalid,
    Unsupported,
    Untrusted,
}

impl CertBadge {
    pub fn icon(self) -> &'static str {
        match self {
            CertBadge::Trusted => "trusted",
            CertBadge::Valid => "valid",
            CertBadge::Expired => "expired",
            CertBadge::NotYetValid => "not-yet-valid",
            CertBadge::Revoked => "revoked",
            CertBadge::Invalid => "invalid",
            CertBadge::Unsupported => "unsupported",
            CertBadge::Untrusted => "untrusted",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CertBadge::Trusted => "Trusted",
            CertBadge::Valid => "Valid",
            CertBadge::Expired => "Expired",
            CertBadge::NotYetValid => "Not yet valid",
            CertBadge::Revoked => "Revoked",
            CertBadge::Invalid => "Invalid",
            CertBadge::Unsupported => "Can't be checked",
            CertBadge::Untrusted => "Untrusted",
        }
    }
}

/// Where the validation time falls in a certificate's validity period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityState {
    Current,
    Expired,
    NotYetValid,
}

impl ValidityState {
    pub fn at(cert: &Certificate, time: DateTime<Utc>) -> ValidityState {
        if time < cert.not_before {
            ValidityState::NotYetValid
        } else if time > cert.not_after {
            ValidityState::Expired
        } else {
            ValidityState::Current
        }
    }
}

/// The checks on one certificate of the path.
#[derive(Debug, Clone)]
pub struct CertReport {
    pub cert: Arc<Certificate>,
    /// Where the certificate came from: a source label, `"target"`, or the
    /// trust anchors' label.
    pub source: String,
    pub is_anchor: bool,
    pub checks: Vec<Check>,
    /// The link to the certificate above it; `None` for the anchor and for an
    /// untrusted self-signed root.
    pub link: Option<LinkStatus>,
    pub validity: ValidityState,
}

impl CertReport {
    fn any(&self, status: Status) -> bool {
        self.checks.iter().any(|c| c.status == status)
    }

    fn fails(&self, kind: CheckKind) -> bool {
        self.checks
            .iter()
            .any(|c| c.kind == kind && c.status == Status::Fail)
    }

    /// Whether a CRL or OCSP responder says the certificate is revoked. A
    /// revocation check that fails for want of usable evidence doesn't count.
    fn is_revoked(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.revoked && c.kind == CheckKind::Revocation && c.status == Status::Fail)
    }

    pub fn badge(&self) -> CertBadge {
        if self.is_anchor && !self.any(Status::Fail) && !self.any(Status::Unsupported) {
            CertBadge::Trusted
        } else if self.is_revoked() {
            CertBadge::Revoked
        } else if self.fails(CheckKind::Validity) {
            match self.validity {
                ValidityState::NotYetValid => CertBadge::NotYetValid,
                _ => CertBadge::Expired,
            }
        } else if self.fails(CheckKind::TrustAnchor) {
            CertBadge::Untrusted
        } else if self.any(Status::Fail) {
            CertBadge::Invalid
        } else if self.any(Status::Unsupported) {
            CertBadge::Unsupported
        } else {
            CertBadge::Valid
        }
    }

    /// Whether this certificate is one the summary counts as a problem.
    pub fn has_problem(&self, verdict: Verdict) -> bool {
        self.any(Status::Fail) || (verdict == Verdict::Unsupported && self.any(Status::Unsupported))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    Unsupported,
}

impl Verdict {
    /// `Invalid` if any check failed, else `Unsupported` if any check couldn't
    /// be performed, else `Valid`. `NotChecked` never changes the verdict.
    pub(crate) fn of(certs: &[CertReport]) -> Verdict {
        let statuses = || certs.iter().flat_map(|r| &r.checks).map(|c| c.status);
        if statuses().any(|s| s == Status::Fail) {
            Verdict::Invalid
        } else if statuses().any(|s| s == Status::Unsupported) {
            Verdict::Unsupported
        } else {
            Verdict::Valid
        }
    }
}

/// The outcome of validating one path, leaf first and the anchor last.
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub verdict: Verdict,
    pub certs: Vec<CertReport>,
    pub anchored: bool,
    pub time: DateTime<Utc>,
    pub purpose: Purpose,
    pub hostname: Option<String>,
    pub anchors_label: String,
}

impl ValidationResult {
    pub fn heading(&self) -> &'static str {
        match self.verdict {
            Verdict::Valid => "Valid",
            Verdict::Invalid => "Validation failed",
            Verdict::Unsupported => "Can't be fully checked",
        }
    }

    pub fn body(&self) -> String {
        let n = self.certs.len();
        match self.verdict {
            Verdict::Valid => {
                let k = self
                    .certs
                    .iter()
                    .filter(|r| {
                        r.checks.iter().any(|c| {
                            c.kind == CheckKind::Revocation && c.status == Status::NotChecked
                        })
                    })
                    .count();
                if n == 1 {
                    let mut s = "The certificate passed every check.".to_string();
                    if k > 0 {
                        s.push_str(" Revocation wasn't checked for it.");
                    }
                    s
                } else {
                    let mut s = format!("All {n} certificates passed every check.");
                    if k > 0 {
                        s.push_str(&format!(" Revocation wasn't checked for {k} of them."));
                    }
                    s
                }
            }
            Verdict::Invalid if n == 1 => "The certificate has a problem.".to_string(),
            Verdict::Invalid => {
                let k = self.problems();
                let verb = if k == 1 { "has" } else { "have" };
                format!("{k} of {n} certificates {verb} a problem.")
            }
            Verdict::Unsupported if n == 1 => {
                "The certificate uses something Rusty ASN.1 can't check.".to_string()
            }
            Verdict::Unsupported => {
                let k = self.problems();
                let verb = if k == 1 { "uses" } else { "use" };
                format!("{k} of {n} certificates {verb} something Rusty ASN.1 can't check.")
            }
        }
    }

    fn problems(&self) -> usize {
        self.certs
            .iter()
            .filter(|r| r.has_problem(self.verdict))
            .count()
    }
}

/// Builds candidate paths for `input.target` and returns the best result:
/// the first valid path, else the first unsupported one, else the first
/// anchored path whose signatures all verify, else the first anchored path,
/// else the partial path.
///
/// A build cut short by its limits needs no special handling here: only a
/// path that was built can be Valid, so a missing path can only leave the
/// result non-Valid.
pub fn validate(input: &ValidationInput) -> ValidationResult {
    validate_with(input, &revocation::ValidationCache::default())
}

/// [`validate`] with a cache the caller can inspect. Building ranks
/// candidates with the cache's signature verifications, so paths reuse them.
pub(crate) fn validate_with(
    input: &ValidationInput,
    cache: &revocation::ValidationCache,
) -> ValidationResult {
    let paths = build_paths_with(
        &input.target,
        input.anchors,
        &input.sources,
        input.time,
        &BuildOptions::default(),
        &cache.signatures,
    )
    .paths;
    validate_paths(paths, input, cache)
}

/// Picks the best result among `paths` (see [`validate`]). One revocation
/// cache serves every path, so CRL work isn't repeated per path.
fn validate_paths(
    paths: Vec<CandidatePath>,
    input: &ValidationInput,
    cache: &revocation::ValidationCache,
) -> ValidationResult {
    let mut results: Vec<ValidationResult> = paths
        .iter()
        .map(|p| path::validate_path_at(p, input, 0, cache))
        .collect();
    let pick = |pred: &dyn Fn(&ValidationResult) -> bool| results.iter().position(pred);
    let signatures_pass = |r: &ValidationResult| {
        r.certs
            .iter()
            .flat_map(|c| &c.checks)
            .filter(|c| c.kind == CheckKind::Signature)
            .all(|c| c.status == Status::Pass)
    };
    if results.is_empty() {
        // Path building always offers at least the target; should it ever
        // not, explain a missing issuer rather than fail silently.
        let alone = CandidatePath {
            certs: vec![input.target.clone()],
            sources: vec!["target".to_string()],
            anchor: None,
        };
        return path::validate_path_at(&alone, input, 0, cache);
    }
    let index = pick(&|r| r.verdict == Verdict::Valid)
        .or_else(|| pick(&|r| r.verdict == Verdict::Unsupported))
        .or_else(|| pick(&|r| r.anchored && signatures_pass(r)))
        .or_else(|| pick(&|r| r.anchored))
        .unwrap_or(0);
    results.swap_remove(index)
}

/// Validates one candidate path (RFC 5280 §6.1), for tests.
#[cfg(test)]
fn validate_path(path: &CandidatePath, input: &ValidationInput) -> ValidationResult {
    path::validate_path_at(path, input, 0, &revocation::ValidationCache::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CertPool;
    use crate::test_util::fixture;

    fn cert(name: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(name)).unwrap())
    }

    fn t(day: &str) -> DateTime<Utc> {
        format!("{day}T00:00:00Z").parse().unwrap()
    }

    struct Setup {
        anchors: TrustAnchors,
        pool: CertPool,
    }

    impl Setup {
        fn new(anchors: &[&str], pool: &[&str]) -> Setup {
            Setup {
                anchors: TrustAnchors::new(
                    "Test anchors",
                    anchors.iter().map(|f| cert(f)).collect(),
                ),
                pool: CertPool::new("bundle.pem", pool.iter().map(|f| cert(f)).collect()),
            }
        }

        fn input(
            &self,
            target: Arc<Certificate>,
            purpose: Purpose,
            time: DateTime<Utc>,
        ) -> ValidationInput<'_> {
            ValidationInput {
                target,
                anchors: &self.anchors,
                sources: vec![&self.pool],
                crls: Vec::new(),
                ocsp: Vec::new(),
                time,
                purpose,
                hostname: None,
                revocation: RevocationMode::Off,
                policy: PolicyInput::default(),
            }
        }
    }

    fn run(
        target: &str,
        purpose: Purpose,
        host: Option<&str>,
        time: DateTime<Utc>,
    ) -> ValidationResult {
        let s = Setup::new(&["root.pem"], &["int.pem"]);
        let mut input = s.input(cert(target), purpose, time);
        input.hostname = host.map(str::to_string);
        validate(&input)
    }

    fn run_with_pool(
        target: &str,
        pool: &[&str],
        purpose: Purpose,
        time: DateTime<Utc>,
    ) -> ValidationResult {
        let s = Setup::new(&["root.pem"], pool);
        validate(&s.input(cert(target), purpose, time))
    }

    fn run_anchors(target: &str, anchors: &[&str], pool: &[&str]) -> ValidationResult {
        let s = Setup::new(anchors, pool);
        validate(&s.input(cert(target), Purpose::Any, t("2026-06-01")))
    }

    fn find(r: &ValidationResult, i: usize, kind: CheckKind) -> &Check {
        r.certs[i]
            .checks
            .iter()
            .find(|c| c.kind == kind)
            .unwrap_or_else(|| {
                panic!(
                    "no {kind:?} check on certificate {i}: {:#?}",
                    r.certs[i].checks
                )
            })
    }

    fn expl(r: &ValidationResult, i: usize, kind: CheckKind) -> &str {
        &find(r, i, kind).explanation
    }

    fn status(r: &ValidationResult, i: usize, kind: CheckKind) -> Status {
        find(r, i, kind).status
    }

    /// Copies of int.pem: the same key, distinct fingerprints.
    fn int_copies(n: u8) -> Vec<Arc<Certificate>> {
        let int = cert("int.pem");
        (0..n)
            .map(|i| {
                let mut c = (*int).clone();
                c.der.push(i);
                c.rehash();
                Arc::new(c)
            })
            .collect()
    }

    #[test]
    fn each_certificate_signature_is_verified_once_per_validation() {
        // Final review I2: eight copies of int give eight paths for the
        // leaf. Ranking and every path share one verification per
        // (certificate, issuer key).
        let s = Setup {
            anchors: TrustAnchors::new("Test anchors", vec![cert("root.pem")]),
            pool: CertPool::new("bundle.pem", int_copies(8)),
        };
        let before = crate::sig::verify_calls();
        let r = validate(&s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01")));
        let calls = crate::sig::verify_calls() - before;
        assert_eq!(r.verdict, Verdict::Valid);
        // The leaf under int's key once, and each copy under the root's.
        assert_eq!(calls, 1 + 8);
    }

    #[test]
    fn a_spent_signature_budget_is_a_limit_never_a_pass() {
        let s = Setup::new(&["root.pem"], &["int.pem"]);
        let input = s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01"));
        let cache = revocation::ValidationCache::default();
        assert_eq!(validate_with(&input, &cache).verdict, Verdict::Valid);
        assert_eq!(cache.signatures.spent(), 2);
        // Ranking spends the only verification on the leaf; the Issuing
        // CA's own signature is then over budget.
        let cache = revocation::ValidationCache::with_signature_budget(1);
        let r = validate_with(&input, &cache);
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(status(&r, 0, CheckKind::Signature), Status::Pass);
        assert_eq!(status(&r, 1, CheckKind::Signature), Status::Unsupported);
        assert_eq!(
            expl(&r, 1, CheckKind::Signature),
            "Rusty ASN.1 reached a limit before it could check this signature: it checks at most 1024 certificate signatures in one validation."
        );
        assert_eq!(r.certs[1].link, Some(LinkStatus::SignatureUnsupported));
    }

    #[test]
    fn look_alike_lattices_cost_one_verification_per_pair() {
        // Final review I2: two certificates per level that share each
        // level's key. Every path is validated, yet each (certificate,
        // issuer key) is verified once.
        let int2 = cert("int2.pem");
        let mut pool = int_copies(2);
        pool.extend((0..2u8).map(|i| {
            let mut c = (*int2).clone();
            c.der.push(i);
            c.rehash();
            Arc::new(c)
        }));
        let s = Setup {
            anchors: TrustAnchors::new("Test anchors", vec![cert("root.pem")]),
            pool: CertPool::new("bundle.pem", pool),
        };
        let input = s.input(cert("leaf2.pem"), Purpose::Any, t("2026-06-01"));
        let cache = revocation::ValidationCache::default();
        let r = validate_with(&input, &cache);
        // (int's pathLenConstraint 0 fails the path; every signature is
        // still checked.)
        assert!(r.anchored);
        assert_eq!(r.certs.len(), 4);
        // leaf2 under int2's key (1), each int2 copy under int's key (2),
        // each int copy under the root's key (2), over four paths.
        assert_eq!(cache.signatures.spent(), 5);
    }

    #[test]
    fn os_roots_anchor_only_tls_and_any_purpose() {
        // Ruling F-c. sig-p256.pem has no key usage or extended key usage,
        // so as its own anchor it passes every target check for every
        // purpose; only where the anchor came from decides.
        let target = cert("sig-p256.pem");
        let run = |anchors: &TrustAnchors, purpose| {
            let pool = CertPool::new("bundle.pem", Vec::new());
            validate(&input_with(target.clone(), anchors, &pool, purpose))
        };
        let os = TrustAnchors::new_tls_only("OS trust store", vec![target.clone()]);
        let file = TrustAnchors::new("anchors.pem", vec![target.clone()]);
        for purpose in [Purpose::TlsServer, Purpose::TlsClient, Purpose::Any] {
            let r = run(&os, purpose);
            assert_eq!(
                status(&r, 0, CheckKind::TrustAnchor),
                Status::Pass,
                "{purpose:?}"
            );
        }
        for (purpose, what) in [
            (Purpose::CodeSigning, "code signing"),
            (Purpose::Email, "email"),
        ] {
            let r = run(&os, purpose);
            assert_eq!(r.verdict, Verdict::Unsupported, "{purpose:?}");
            assert_eq!(status(&r, 0, CheckKind::TrustAnchor), Status::Unsupported);
            assert_eq!(
                expl(&r, 0, CheckKind::TrustAnchor),
                format!(
                    "sig p256 comes from the system trust store, which lists roots trusted for websites. To check {what} certificates, choose a trust anchor file."
                )
            );
            assert_eq!(run(&file, purpose).verdict, Verdict::Valid, "{purpose:?}");
        }
        // Below an OS root too.
        let s = Setup::new(&[], &["int.pem"]);
        let os = TrustAnchors::new_tls_only("OS trust store", vec![cert("root.pem")]);
        let mut input = s.input(cert("leaf.pem"), Purpose::CodeSigning, t("2026-06-01"));
        input.anchors = &os;
        let r = validate(&input);
        assert_eq!(status(&r, 2, CheckKind::TrustAnchor), Status::Unsupported);
    }

    #[test]
    fn good_chain_is_valid_for_tls_server() {
        let r = run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("api.example.test"),
            t("2026-06-01"),
        );
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(r.certs.len(), 3);
        assert!(r.certs[2].is_anchor);
        assert_eq!(r.certs[0].link, Some(LinkStatus::SignatureVerified));
        assert_eq!(
            expl(&r, 0, CheckKind::ExtendedKeyUsage),
            "TLS server is allowed."
        );
        assert_eq!(
            expl(&r, 1, CheckKind::BasicConstraints),
            "CA, pathLenConstraint 0, and no CA below it."
        );
    }

    #[test]
    fn good_chain_details() {
        let r = run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("api.example.test"),
            t("2026-06-01"),
        );
        assert!(r.anchored);
        assert_eq!(r.anchors_label, "Test anchors");
        assert_eq!(r.certs[0].source, "target");
        assert_eq!(r.certs[1].source, "bundle.pem");
        assert_eq!(r.certs[2].source, "Test anchors");
        assert_eq!(r.certs[1].link, Some(LinkStatus::SignatureVerified));
        assert_eq!(r.certs[2].link, None);
        assert_eq!(
            r.certs.iter().map(CertReport::badge).collect::<Vec<_>>(),
            [CertBadge::Valid, CertBadge::Valid, CertBadge::Trusted]
        );
        assert_eq!(
            expl(&r, 2, CheckKind::TrustAnchor),
            "Rusty Test Root CA is one of your trust anchors (Test anchors)."
        );
        assert_eq!(expl(&r, 2, CheckKind::Validity), "Valid until 2045-01-01.");
        assert_eq!(
            expl(&r, 1, CheckKind::Signature),
            "Signed by Rusty Test Root CA (sha256WithRSAEncryption)."
        );
        assert_eq!(
            expl(&r, 0, CheckKind::KeyUsage),
            "Digital signature is allowed."
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Hostname),
            "api.example.test matches a DNS name in the SAN."
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revocation checking is off."
        );
        // The anchor's key usage and basic constraints are not checked.
        assert_eq!(
            r.certs[2].checks.iter().map(|c| c.kind).collect::<Vec<_>>(),
            [CheckKind::Validity, CheckKind::TrustAnchor]
        );
        assert_eq!(r.heading(), "Valid");
        assert_eq!(
            r.body(),
            "All 3 certificates passed every check. Revocation wasn't checked for 2 of them."
        );
    }

    #[test]
    fn checks_are_listed_in_order() {
        let r = run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("api.example.test"),
            t("2026-06-01"),
        );
        for report in &r.certs {
            let order: Vec<u8> = report.checks.iter().map(|c| c.kind as u8).collect();
            let mut sorted = order.clone();
            sorted.sort();
            assert_eq!(order, sorted);
        }
        assert_eq!(
            r.certs[0].checks.iter().map(|c| c.kind).collect::<Vec<_>>(),
            [
                CheckKind::Validity,
                CheckKind::Signature,
                CheckKind::KeyUsage,
                CheckKind::ExtendedKeyUsage,
                CheckKind::Hostname,
                CheckKind::Revocation,
            ]
        );
    }

    #[test]
    fn expired_and_not_yet_valid() {
        let r = run("leaf.pem", Purpose::Any, None, t("2045-03-01"));
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::Validity),
            "Expired on 2045-01-01 00:00:00 UTC, 59 days ago."
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Expired);
        let early = run("leaf.pem", Purpose::Any, None, t("2024-06-01"));
        assert_eq!(
            expl(&early, 0, CheckKind::Validity),
            "Not valid until 2025-01-01 00:00:00 UTC."
        );
        assert_eq!(early.certs[0].badge(), CertBadge::NotYetValid);
        assert_eq!(early.certs[0].validity, ValidityState::NotYetValid);
        // The anchor's dates are checked too (stricter than RFC 5280).
        assert_eq!(early.certs[2].badge(), CertBadge::NotYetValid);
        assert_eq!(early.body(), "3 of 3 certificates have a problem.");
    }

    #[test]
    fn expired_day_counts() {
        let at = |s: &str| -> DateTime<Utc> { s.parse().unwrap() };
        let r = run("leaf.pem", Purpose::Any, None, at("2045-01-02T00:00:00Z"));
        assert_eq!(
            expl(&r, 0, CheckKind::Validity),
            "Expired on 2045-01-01 00:00:00 UTC, 1 day ago."
        );
        let r = run("leaf.pem", Purpose::Any, None, at("2045-01-01T12:00:00Z"));
        assert_eq!(
            expl(&r, 0, CheckKind::Validity),
            "Expired on 2045-01-01 00:00:00 UTC, less than a day ago."
        );
        // The last second of the validity period is still valid.
        let r = run("leaf.pem", Purpose::Any, None, at("2045-01-01T00:00:00Z"));
        assert_eq!(r.verdict, Verdict::Valid);
    }

    #[test]
    fn pathlen_zero_violation_explained() {
        let r = run_with_pool(
            "leaf2.pem",
            &["int.pem", "int2.pem"],
            Purpose::Any,
            t("2026-06-01"),
        );
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(r.certs.iter().flat_map(|c| &c.checks).any(|k| k.explanation
            == "Rusty Test Issuing CA has pathLenConstraint 0 but issues another CA."));
        // The failure is on the CA that breaks the limit: the sub CA.
        assert_eq!(status(&r, 1, CheckKind::PathLength), Status::Fail);
        assert_eq!(r.certs[1].badge(), CertBadge::Invalid);
        assert_eq!(
            expl(&r, 2, CheckKind::BasicConstraints),
            "CA, pathLenConstraint 0, and 1 CA below it."
        );
        assert_eq!(
            expl(&r, 1, CheckKind::BasicConstraints),
            "CA, no path length limit."
        );
        assert_eq!(r.body(), "1 of 4 certificates has a problem.");
    }

    #[test]
    fn wrong_purpose_and_unknown_critical() {
        assert_eq!(
            expl(
                &run("leaf.pem", Purpose::CodeSigning, None, t("2026-06-01")),
                0,
                CheckKind::ExtendedKeyUsage
            ),
            "Extended key usage doesn't include Code signing: it has TLS server, TLS client."
        );
        assert_eq!(
            expl(
                &run(
                    "leaf-critical-unknown.pem",
                    Purpose::Any,
                    None,
                    t("2026-06-01")
                ),
                0,
                CheckKind::CriticalExtensions
            ),
            "Has a critical 1.3.6.1.4.1.55555.2 extension that Rusty ASN.1 doesn't understand."
        );
        assert_eq!(
            run(
                "leaf-critical-unknown.pem",
                Purpose::Any,
                None,
                t("2026-06-01")
            )
            .verdict,
            Verdict::Invalid
        );
    }

    #[test]
    fn purpose_any_skips_usage_checks() {
        let r = run(
            "leaf.pem",
            Purpose::Any,
            Some("other.example.test"),
            t("2026-06-01"),
        );
        assert_eq!(r.verdict, Verdict::Valid);
        for kind in [
            CheckKind::KeyUsage,
            CheckKind::ExtendedKeyUsage,
            CheckKind::Hostname,
        ] {
            assert!(r.certs[0].checks.iter().all(|c| c.kind != kind), "{kind:?}");
        }
    }

    #[test]
    fn hostname_mismatch_and_missing() {
        let r = run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("foo.example.test"),
            t("2026-06-01"),
        );
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 0, CheckKind::Hostname), Status::Fail);
        let r = run("leaf.pem", Purpose::TlsServer, None, t("2026-06-01"));
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Hostname), Status::NotChecked);
        assert_eq!(expl(&r, 0, CheckKind::Hostname), "No hostname was given.");
        let r = run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("192.0.2.10"),
            t("2026-06-01"),
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Hostname),
            "192.0.2.10 matches an IP address in the SAN."
        );
    }

    #[test]
    fn constrained_ca_fixtures() {
        assert_eq!(
            run_with_pool(
                "leaf-nc-ok.pem",
                &["int-nc.pem"],
                Purpose::Any,
                t("2026-06-01")
            )
            .verdict,
            Verdict::Valid
        );
        let bad = run_with_pool(
            "leaf-nc-excluded.pem",
            &["int-nc.pem"],
            Purpose::Any,
            t("2026-06-01"),
        );
        assert_eq!(
            expl(&bad, 0, CheckKind::NameConstraints),
            "bad.example.test is in a subtree Rusty Constrained CA excludes."
        );
        let out = run_with_pool(
            "leaf-nc-outside.pem",
            &["int-nc.pem"],
            Purpose::Any,
            t("2026-06-01"),
        );
        assert_eq!(
            expl(&out, 0, CheckKind::NameConstraints),
            "api.example.org is outside the names Rusty Constrained CA permits."
        );
    }

    #[test]
    fn policy_mapping_is_unsupported_never_valid() {
        let r = run_with_pool(
            "leaf-policymap.pem",
            &["int-policymap.pem"],
            Purpose::Any,
            t("2026-06-01"),
        );
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(r.heading(), "Can't be fully checked");
        assert_eq!(
            expl(&r, 1, CheckKind::Policies),
            "Uses Policy mappings, which Rusty ASN.1 doesn't check."
        );
        assert_eq!(status(&r, 1, CheckKind::Policies), Status::Unsupported);
        assert_eq!(r.certs[1].badge(), CertBadge::Unsupported);
        assert_eq!(
            r.body(),
            "1 of 3 certificates uses something Rusty ASN.1 can't check."
        );
    }

    #[test]
    fn untrusted_root_and_missing_issuer() {
        let r = run_anchors("leaf.pem", &[], &["int.pem", "root.pem"]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(!r.anchored);
        assert_eq!(r.certs.last().unwrap().badge(), CertBadge::Untrusted);
        let r = run_anchors("leaf.pem", &["root.pem"], &[]);
        assert_eq!(
            r.certs.last().unwrap().link,
            Some(LinkStatus::IssuerNotFound)
        );
    }

    #[test]
    fn untrusted_root_details() {
        let r = run_anchors("leaf.pem", &[], &["int.pem", "root.pem"]);
        assert_eq!(r.certs.len(), 3);
        let root = r.certs.last().unwrap();
        assert!(!root.is_anchor);
        assert_eq!(root.link, None);
        assert_eq!(
            expl(&r, 2, CheckKind::TrustAnchor),
            "Rusty Test Root CA is a self-signed root that isn't one of your trust anchors."
        );
        assert_eq!(
            expl(&r, 2, CheckKind::Signature),
            "Signed by Rusty Test Root CA (sha256WithRSAEncryption)."
        );
        assert_eq!(status(&r, 2, CheckKind::Revocation), Status::NotChecked);
        // Below the untrusted root, everything else checks out.
        assert_eq!(r.certs[0].badge(), CertBadge::Valid);
        assert_eq!(r.certs[1].badge(), CertBadge::Valid);
        assert_eq!(r.body(), "1 of 3 certificates has a problem.");
    }

    #[test]
    fn missing_issuer_details() {
        let r = run_anchors("leaf.pem", &["root.pem"], &[]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(!r.anchored);
        assert_eq!(r.certs.len(), 1);
        assert_eq!(
            expl(&r, 0, CheckKind::Issuer),
            "No issuer certificate was found for CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US. Add it to the file, open it, or fetch it online."
        );
        assert_eq!(status(&r, 0, CheckKind::Signature), Status::NotChecked);
        assert_eq!(
            expl(&r, 0, CheckKind::Signature),
            "The issuer wasn't found, so the signature can't be checked."
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Invalid);
        assert_eq!(r.body(), "The certificate has a problem.");
    }

    #[test]
    fn tampered_signature_fails() {
        let s = Setup::new(&["sig-p256.pem"], &[]);
        let tampered = cert("sig-p256-tampered.der");
        assert_ne!(
            tampered.fingerprint_sha256(),
            cert("sig-p256.pem").fingerprint_sha256()
        );
        let r = validate(&s.input(tampered, Purpose::Any, t("2026-06-01")));
        assert!(r.anchored);
        assert_eq!(r.certs.len(), 2);
        assert_eq!(status(&r, 0, CheckKind::Signature), Status::Fail);
        assert_eq!(
            expl(&r, 0, CheckKind::Signature),
            "The signature doesn't match sig p256's public key."
        );
        assert_eq!(r.certs[0].link, Some(LinkStatus::SignatureInvalid));
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    #[test]
    fn target_that_is_an_anchor_is_trusted() {
        let r = run_anchors("root.pem", &["root.pem"], &[]);
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(r.certs.len(), 1);
        assert_eq!(r.certs[0].badge(), CertBadge::Trusted);
        assert_eq!(r.body(), "The certificate passed every check.");
    }

    /// An input with no CRLs or OCSP, revocation off and default policies.
    fn input_with<'a>(
        target: Arc<Certificate>,
        anchors: &'a TrustAnchors,
        pool: &'a CertPool,
        purpose: Purpose,
    ) -> ValidationInput<'a> {
        ValidationInput {
            target,
            anchors,
            sources: vec![pool],
            crls: Vec::new(),
            ocsp: Vec::new(),
            time: t("2026-06-01"),
            purpose,
            hostname: None,
            revocation: RevocationMode::Off,
            policy: PolicyInput::default(),
        }
    }

    /// Validates `target` (already modified by the test) under root and int.
    fn run_cert(target: Certificate, anchors: Vec<Arc<Certificate>>) -> ValidationResult {
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let anchors = TrustAnchors::new("Test anchors", anchors);
        validate(&input_with(Arc::new(target), &anchors, &pool, Purpose::Any))
    }

    /// Validates leaf.pem under `int` (int.pem modified by the test) and root.
    fn run_under_int(int: Certificate, purpose: Purpose) -> ValidationResult {
        let pool = CertPool::new("bundle.pem", vec![Arc::new(int)]);
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        validate(&input_with(cert("leaf.pem"), &anchors, &pool, purpose))
    }

    fn ext(oid: ObjectIdentifier, critical: bool, value: &[u8]) -> crate::cert::Extension {
        crate::cert::Extension {
            oid,
            critical,
            value: value.to_vec(),
            range: 0..0,
        }
    }

    fn set_critical(c: &mut Certificate, oid: ObjectIdentifier) {
        c.extensions
            .iter_mut()
            .find(|e| e.oid == oid)
            .unwrap()
            .critical = true;
    }

    fn int() -> Certificate {
        Certificate::from_der(&fixture("int.pem")).unwrap()
    }

    fn leaf() -> Certificate {
        Certificate::from_der(&fixture("leaf.pem")).unwrap()
    }

    #[test]
    fn prefers_a_valid_path_over_an_invalid_one() {
        // A second anchor with the root's name but the wrong key (and so a
        // different fingerprint) gives a second, invalid path.
        let mut impostor = Certificate::from_der(&fixture("root.pem")).unwrap();
        impostor.spki = cert("int.pem").spki.clone();
        impostor.der.push(0);
        impostor.rehash();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        for anchors in [
            vec![Arc::new(impostor.clone()), cert("root.pem")],
            vec![cert("root.pem"), Arc::new(impostor.clone())],
        ] {
            let anchors = TrustAnchors::new("Test anchors", anchors);
            let input = input_with(cert("leaf.pem"), &anchors, &pool, Purpose::Any);
            let paths = crate::build::build_paths(
                &input.target,
                &anchors,
                &input.sources,
                input.time,
                &BuildOptions::default(),
            )
            .paths;
            let verdicts: Vec<Verdict> = paths
                .iter()
                .map(|p| validate_path(p, &input).verdict)
                .collect();
            assert_eq!(verdicts.len(), 2);
            assert!(verdicts.contains(&Verdict::Invalid) && verdicts.contains(&Verdict::Valid));
            let r = validate(&input);
            assert_eq!(r.verdict, Verdict::Valid);
            assert_eq!(r.certs[2].cert.der, cert("root.pem").der);
        }
    }

    #[test]
    fn dsa_parameters_are_inherited_from_the_issuer() {
        // anchor (DSA with parameters) -> CA with the same key but no
        // parameters -> target signed by that key. The target's signature
        // only verifies with the anchor's parameters.
        let anchor = cert("sig-dsa.pem");
        let mut ca = (*anchor).clone();
        ca.spki.algorithm.params = None;
        ca.der.push(1);
        ca.rehash();
        let mut target = (*anchor).clone();
        target.der.push(2);
        target.rehash();
        let anchors = TrustAnchors::new("Test anchors", vec![anchor.clone()]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let input = input_with(Arc::new(target), &anchors, &pool, Purpose::Any);
        let path = CandidatePath {
            certs: vec![input.target.clone(), Arc::new(ca)],
            sources: vec!["target".into(), "bundle.pem".into()],
            anchor: Some(anchor),
        };
        let r = validate_path(&path, &input);
        assert_eq!(status(&r, 0, CheckKind::Signature), Status::Pass);
        assert_eq!(r.verdict, Verdict::Valid, "{:#?}", r.certs);
    }

    #[test]
    fn inner_and_outer_signature_algorithms_must_match() {
        let mut c = leaf();
        c.tbs_signature_alg.oid = oids::ECDSA_WITH_SHA256;
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::Signature),
            "The signature algorithm inside the certificate doesn't match the outer one."
        );
        assert_eq!(r.certs[0].link, Some(LinkStatus::SignatureInvalid));
    }

    #[test]
    fn unknown_issuer_key_is_unsupported_never_valid() {
        let mut root = Certificate::from_der(&fixture("root.pem")).unwrap();
        root.spki.algorithm.oid = "1.2.3.4".parse().unwrap();
        let r = run_cert(leaf(), vec![Arc::new(root)]);
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(status(&r, 1, CheckKind::Signature), Status::Unsupported);
        assert_eq!(r.certs[1].link, Some(LinkStatus::SignatureUnsupported));
        assert_eq!(r.certs[1].badge(), CertBadge::Unsupported);
    }

    #[test]
    fn extensions_on_a_v1_certificate_fail() {
        let mut c = leaf();
        c.version = 1;
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "This is a version 1 certificate, but only version 3 certificates can have extensions."
        );
    }

    #[test]
    fn unreadable_extension_fails() {
        let mut c = leaf();
        let ku = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::KEY_USAGE)
            .unwrap();
        ku.value = vec![0x05, 0x00];
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "The Key usage extension can't be read."
        );

        // Non-critical but processed: still a failure, never ignored.
        let mut c = leaf();
        let eku = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::EXT_KEY_USAGE)
            .unwrap();
        assert!(!eku.critical);
        eku.value = vec![0x30, 0x00];
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "The Extended key usage extension can't be read."
        );
    }

    #[test]
    fn critical_aki_fails() {
        let mut c = leaf();
        let aki = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::AUTHORITY_KEY_IDENTIFIER)
            .unwrap();
        aki.critical = true;
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "The Authority key identifier extension is marked critical, which RFC 5280 doesn't allow."
        );
    }

    #[test]
    fn ca_without_basic_constraints_or_cert_sign_fails() {
        let mut no_bc = int();
        no_bc
            .extensions
            .retain(|e| e.oid != oids::BASIC_CONSTRAINTS);
        let r = run_under_int(no_bc, Purpose::Any);
        assert_eq!(
            expl(&r, 1, CheckKind::BasicConstraints),
            "Rusty Test Issuing CA issues certificates but has no basic constraints extension saying it is a CA."
        );

        let mut no_cert_sign = int();
        let ku = no_cert_sign
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::KEY_USAGE)
            .unwrap();
        // keyUsage BIT STRING with only digitalSignature.
        ku.value = vec![0x03, 0x02, 0x07, 0x80];
        let r = run_under_int(no_cert_sign, Purpose::Any);
        assert_eq!(
            expl(&r, 1, CheckKind::KeyUsage),
            "Rusty Test Issuing CA isn't allowed to sign certificates: its key usage lacks certificate signing."
        );
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    #[test]
    fn intermediate_eku_limits_the_purpose() {
        let mut limited = int();
        // ExtKeyUsageSyntax with only codeSigning.
        let code_signing = [
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
        ];
        limited
            .extensions
            .push(ext(oids::EXT_KEY_USAGE, false, &code_signing));
        let r = run_under_int(limited.clone(), Purpose::TlsServer);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 1, CheckKind::ExtendedKeyUsage), Status::Fail);
        assert_eq!(
            expl(&r, 1, CheckKind::ExtendedKeyUsage),
            "Rusty Test Issuing CA limits the certificates below it to Code signing, which doesn't include TLS server."
        );
        // anyPurpose skips the check.
        assert_eq!(run_under_int(limited, Purpose::Any).verdict, Verdict::Valid);
    }

    #[test]
    fn self_issued_intermediate_does_not_use_up_path_length() {
        // root -> int (pathLenConstraint 0) -> CA -> leaf. The CA reuses int's
        // name and key, so every signature verifies (it is int2's TBS, signed
        // by int's key) and only its name decides whether it counts.
        let path_with = |self_issued: bool| {
            let mut ca = Certificate::from_der(&fixture("int2.pem")).unwrap();
            ca.spki = int().spki;
            if self_issued {
                ca.subject = int().subject;
            }
            ca.der.push(9);
            ca.rehash();
            let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
            let pool = CertPool::new("bundle.pem", Vec::new());
            let mut target = leaf();
            target.issuer = ca.subject.clone();
            let input = input_with(Arc::new(target), &anchors, &pool, Purpose::Any);
            let path = CandidatePath {
                certs: vec![input.target.clone(), Arc::new(ca), cert("int.pem")],
                sources: vec!["target".into(), "bundle.pem".into(), "bundle.pem".into()],
                anchor: Some(cert("root.pem")),
            };
            validate_path(&path, &input)
        };
        let r = path_with(true);
        assert!(r.certs[1].cert.is_self_issued());
        assert_eq!(r.verdict, Verdict::Valid, "{:#?}", r.certs);
        assert_eq!(
            expl(&r, 2, CheckKind::BasicConstraints),
            "CA, pathLenConstraint 0, and no CA below it."
        );
        let r = path_with(false);
        assert_eq!(
            expl(&r, 1, CheckKind::PathLength),
            "Rusty Test Issuing CA has pathLenConstraint 0 but issues another CA."
        );
    }

    #[test]
    fn signature_with_unused_bits_fails() {
        let mut c = leaf();
        c.signature_unused_bits = 1;
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::Signature),
            "The signature is malformed: its BIT STRING has unused bits."
        );
        assert_eq!(r.certs[0].link, Some(LinkStatus::SignatureInvalid));
    }

    #[test]
    fn v1_intermediate_is_rejected() {
        let mut v1 = int();
        v1.version = 1;
        let r = run_under_int(v1, Purpose::Any);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 1, CheckKind::CriticalExtensions), Status::Fail);
    }

    #[test]
    fn policy_constraints_and_inhibit_any_policy_are_unsupported() {
        for (oid, value, name) in [
            (
                oids::POLICY_CONSTRAINTS,
                &[0x30, 0x03, 0x80, 0x01, 0x00][..],
                "Policy constraints",
            ),
            (
                oids::INHIBIT_ANY_POLICY,
                &[0x02, 0x01, 0x00][..],
                "Inhibit any policy",
            ),
        ] {
            let mut ca = int();
            ca.extensions.push(ext(oid, true, value));
            let r = run_under_int(ca, Purpose::Any);
            assert_eq!(r.verdict, Verdict::Unsupported, "{name}");
            assert_eq!(status(&r, 1, CheckKind::Policies), Status::Unsupported);
            assert_eq!(
                expl(&r, 1, CheckKind::Policies),
                format!("Uses {name}, which Rusty ASN.1 doesn't check.")
            );
        }
    }

    /// A DER TLV with a short or two-byte long length.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let n = content.len();
        let mut out = match n {
            0..0x80 => vec![tag, n as u8],
            0x80..0x100 => vec![tag, 0x81, n as u8],
            _ => vec![tag, 0x82, (n >> 8) as u8, n as u8],
        };
        out.extend_from_slice(content);
        out
    }

    /// A nameConstraints value with one subtree: `which` is 0xa0 (permitted)
    /// or 0xa1 (excluded), `base` an encoded GeneralName.
    fn one_subtree(which: u8, base: &[u8]) -> Vec<u8> {
        tlv(0x30, &tlv(which, &tlv(0x30, base)))
    }

    fn dns_subtree(which: u8, name: &str) -> Vec<u8> {
        one_subtree(which, &tlv(0x82, name.as_bytes()))
    }

    #[test]
    fn name_constraints_apply_below_the_ca() {
        let mut ca = int();
        ca.extensions.push(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &dns_subtree(0xa0, "example.test"),
        ));
        let r = run_under_int(ca, Purpose::Any);
        assert_eq!(r.verdict, Verdict::Valid, "{:#?}", r.certs);
        assert_eq!(
            expl(&r, 0, CheckKind::NameConstraints),
            "All names are within Rusty Test Issuing CA's name constraints."
        );
        // The constraints apply below the CA, not to the CA itself.
        assert!(
            r.certs[1]
                .checks
                .iter()
                .all(|c| c.kind != CheckKind::NameConstraints)
        );

        let mut ca = int();
        ca.extensions.push(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &dns_subtree(0xa0, "example.org"),
        ));
        let r = run_under_int(ca, Purpose::Any);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(r.certs[0].badge(), CertBadge::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::NameConstraints),
            "api.example.test is outside the names Rusty Test Issuing CA permits."
        );
    }

    #[test]
    fn anchor_name_constraints_bind_the_path() {
        let mut root = Certificate::from_der(&fixture("root.pem")).unwrap();
        root.extensions.push(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &dns_subtree(0xa1, "api.example.test"),
        ));
        let r = run_cert(leaf(), vec![Arc::new(root)]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::NameConstraints),
            "api.example.test is in a subtree Rusty Test Root CA excludes."
        );
        // int.pem has no DNS names, so nothing constrains it.
        assert!(
            r.certs[1]
                .checks
                .iter()
                .all(|c| c.kind != CheckKind::NameConstraints)
        );

        let mut root = Certificate::from_der(&fixture("root.pem")).unwrap();
        root.extensions
            .push(ext(oids::NAME_CONSTRAINTS, true, &[0x30, 0x02, 0xa0, 0x00]));
        let r = run_cert(leaf(), vec![Arc::new(root)]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 2, CheckKind::NameConstraints),
            "Rusty Test Root CA's name constraints extension can't be read, so the names below it can't be checked."
        );
    }

    #[test]
    fn self_issued_intermediate_skips_name_constraints() {
        // root -> int (excludes its own name) -> CA with int's name and key -> leaf.
        // RFC 5280 §6.1.3 b–c skips the self-issued CA, not the leaf.
        let int_name = int().subject;
        let mut constrained = int();
        constrained.extensions.push(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &one_subtree(0xa1, &tlv(0xa4, &int_name.der)),
        ));
        let mut ca = Certificate::from_der(&fixture("int2.pem")).unwrap();
        ca.spki = int().spki;
        ca.subject = int_name.clone();
        ca.der.push(9);
        ca.rehash();
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let mut target = leaf();
        target.issuer = int_name;
        let input = input_with(Arc::new(target), &anchors, &pool, Purpose::Any);
        let path = CandidatePath {
            certs: vec![input.target.clone(), Arc::new(ca), Arc::new(constrained)],
            sources: vec!["target".into(), "bundle.pem".into(), "bundle.pem".into()],
            anchor: Some(cert("root.pem")),
        };
        let r = validate_path(&path, &input);
        assert!(r.certs[1].cert.is_self_issued());
        assert!(
            r.certs[1]
                .checks
                .iter()
                .all(|c| c.kind != CheckKind::NameConstraints)
        );
        assert_eq!(
            expl(&r, 0, CheckKind::NameConstraints),
            "All names are within Rusty Test Issuing CA's name constraints."
        );
        assert_eq!(r.verdict, Verdict::Valid, "{:#?}", r.certs);
    }

    #[test]
    fn explicit_policy_on_the_path() {
        let s = Setup::new(&["root.pem"], &["int.pem"]);
        let mut input = s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01"));
        let r = validate(&input);
        assert!(
            r.certs[0]
                .checks
                .iter()
                .all(|c| c.kind != CheckKind::Policies)
        );
        // int.pem has no certificate policies, so no policy survives it.
        input.policy.initial_explicit_policy = true;
        let r = validate(&input);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::Policies),
            "No certificate policy is accepted by the whole path."
        );

        // With anyPolicy on the CA, the leaf's policy is accepted.
        let mut ca = int();
        // certificatePolicies: anyPolicy (2.5.29.32.0)
        ca.extensions.push(ext(
            oids::CERTIFICATE_POLICIES,
            false,
            &[0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00],
        ));
        let pool = CertPool::new("bundle.pem", vec![Arc::new(ca)]);
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let mut input = input_with(cert("leaf.pem"), &anchors, &pool, Purpose::Any);
        input.policy.initial_explicit_policy = true;
        let r = validate(&input);
        assert_eq!(r.verdict, Verdict::Valid, "{:#?}", r.certs);
        assert_eq!(
            expl(&r, 0, CheckKind::Policies),
            "Valid for policies: 2.23.140.1.2.2."
        );
        input.policy.initial_policy_set = Some(vec![ObjectIdentifier::new_unwrap("1.2.3.4")]);
        assert_eq!(validate(&input).verdict, Verdict::Invalid);
    }

    #[test]
    fn anchor_target_with_policy_mappings_reports_policies_once() {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("int-policymap.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let mut input = input_with(cert("int-policymap.pem"), &anchors, &pool, Purpose::Any);
        input.policy.initial_explicit_policy = true;
        let r = validate(&input);
        assert_eq!(r.certs.len(), 1);
        let policies: Vec<&Check> = r.certs[0]
            .checks
            .iter()
            .filter(|c| c.kind == CheckKind::Policies)
            .collect();
        assert_eq!(policies.len(), 1, "{policies:#?}");
        assert_eq!(policies[0].status, Status::Unsupported);
        assert_eq!(r.verdict, Verdict::Unsupported);
    }

    #[test]
    fn extensions_that_must_not_be_critical_fail() {
        let mut c = leaf();
        set_critical(&mut c, oids::SUBJECT_KEY_IDENTIFIER);
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "The Subject key identifier extension is marked critical, which RFC 5280 doesn't allow."
        );

        let mut c = leaf();
        // One Attribute: countryOfCitizenship-like OID with an empty SET.
        let sda = [0x30, 0x07, 0x30, 0x05, 0x06, 0x01, 0x2a, 0x31, 0x00];
        c.extensions
            .push(ext(oids::SUBJECT_DIRECTORY_ATTRIBUTES, true, &sda));
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "The Subject directory attributes extension is marked critical, which RFC 5280 doesn't allow."
        );
    }

    /// What the certificate view says about a critical extension must match what validation does.
    #[test]
    fn critical_problem_agrees_with_the_verdict() {
        let dn = [0x30, 0x0e, 0x82, 0x0c].iter().copied();
        let ian: Vec<u8> = dn.chain(*b"example.test").collect();
        let unknown = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.2");
        let base = leaf();
        let value = |oid| base.extension(&oid).unwrap().value.clone();
        for (oid, value, verdict, words) in [
            (
                oids::KEY_USAGE,
                value(oids::KEY_USAGE),
                Verdict::Valid,
                None,
            ),
            (
                oids::CERTIFICATE_POLICIES,
                value(oids::CERTIFICATE_POLICIES),
                Verdict::Valid,
                None,
            ),
            (
                oids::SUBJECT_KEY_IDENTIFIER,
                value(oids::SUBJECT_KEY_IDENTIFIER),
                Verdict::Invalid,
                Some("fails validation"),
            ),
            (
                unknown,
                vec![5, 0],
                Verdict::Invalid,
                Some("fails validation"),
            ),
            (
                oids::ISSUER_ALT_NAME,
                ian,
                Verdict::Unsupported,
                Some("can't be fully checked"),
            ),
            (
                oids::INHIBIT_ANY_POLICY,
                vec![2, 1, 0],
                Verdict::Unsupported,
                Some("can't be fully checked"),
            ),
        ] {
            let mut c = leaf();
            c.extensions.retain(|e| e.oid != oid);
            let mut e = ext(oid, true, &value);
            c.extensions.push(e.clone());
            assert_eq!(
                run_cert(c, vec![cert("root.pem")]).verdict,
                verdict,
                "{oid}"
            );
            let problem = path::critical_problem(&e);
            match words {
                Some(w) => assert!(problem.is_some_and(|p| p.contains(w)), "{oid}: {problem:?}"),
                None => assert_eq!(problem, None, "{oid}"),
            }
            e.critical = false;
            assert_eq!(path::critical_problem(&e), None, "{oid}");
        }
        // CRLs have their own list.
        let e = ext(oids::ISSUING_DISTRIBUTION_POINT, true, &[]);
        assert_eq!(revocation::critical_problem(&e), None);
        assert!(revocation::critical_problem(&ext(unknown, true, &[])).is_some());
        assert_eq!(
            revocation::critical_problem(&ext(unknown, false, &[])),
            None
        );
    }

    #[test]
    fn critical_freshest_crl_is_unsupported() {
        let mut c = leaf();
        let dp = c
            .extension(&oids::CRL_DISTRIBUTION_POINTS)
            .unwrap()
            .value
            .clone();
        c.extensions.push(ext(oids::FRESHEST_CRL, true, &dp));
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(
            status(&r, 0, CheckKind::CriticalExtensions),
            Status::Unsupported
        );
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "Rusty ASN.1 can't check delta CRLs, which the critical Freshest CRL extension points to."
        );
    }

    #[test]
    fn critical_extensions_that_are_not_enforced_are_unsupported() {
        let mut c = leaf();
        set_critical(&mut c, oids::AUTHORITY_INFO_ACCESS);
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "Rusty ASN.1 doesn't check the critical Authority info access extension."
        );

        let mut c = leaf();
        let mut ian = vec![0x30, 0x0e, 0x82, 0x0c];
        ian.extend_from_slice(b"example.test");
        c.extensions.push(ext(oids::ISSUER_ALT_NAME, true, &ian));
        let r = run_cert(c, vec![cert("root.pem")]);
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::CriticalExtensions),
            "Rusty ASN.1 doesn't check the critical Issuer alternative name extension."
        );

        // Non-critical, they change nothing.
        let mut c = leaf();
        c.extensions.push(ext(oids::ISSUER_ALT_NAME, false, &ian));
        assert_eq!(run_cert(c, vec![cert("root.pem")]).verdict, Verdict::Valid);
    }

    #[test]
    fn anchor_target_gets_the_target_checks() {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("leaf.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let mut input = input_with(cert("leaf.pem"), &anchors, &pool, Purpose::TlsServer);
        input.hostname = Some("wrong.example".into());
        let r = validate(&input);
        assert_eq!(r.certs.len(), 1);
        assert!(r.certs[0].is_anchor);
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 0, CheckKind::Hostname), Status::Fail);
        assert_eq!(status(&r, 0, CheckKind::TrustAnchor), Status::Pass);
        assert_eq!(r.certs[0].badge(), CertBadge::Invalid);

        input.hostname = Some("api.example.test".into());
        let r = validate(&input);
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(
            expl(&r, 0, CheckKind::ExtendedKeyUsage),
            "TLS server is allowed."
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Trusted);

        input.purpose = Purpose::CodeSigning;
        assert_eq!(validate(&input).verdict, Verdict::Invalid);
    }

    #[test]
    fn root_as_tls_server_target_fails_on_key_usage() {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let r = validate(&input_with(
            cert("root.pem"),
            &anchors,
            &pool,
            Purpose::TlsServer,
        ));
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::KeyUsage),
            "Key usage doesn't allow TLS server: it has Certificate signing, CRL signing."
        );
    }

    #[test]
    fn anchor_target_gets_extension_checks() {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("leaf-critical-unknown.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let r = validate(&input_with(
            cert("leaf-critical-unknown.pem"),
            &anchors,
            &pool,
            Purpose::Any,
        ));
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 0, CheckKind::CriticalExtensions), Status::Fail);
    }

    #[test]
    fn unsupported_anchor_target_is_not_shown_as_trusted() {
        let mut c = leaf();
        set_critical(&mut c, oids::AUTHORITY_INFO_ACCESS);
        let c = Arc::new(c);
        let anchors = TrustAnchors::new("Test anchors", vec![c.clone()]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let r = validate(&input_with(c, &anchors, &pool, Purpose::Any));
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(r.certs[0].badge(), CertBadge::Unsupported);
        assert_eq!(
            r.body(),
            "The certificate uses something Rusty ASN.1 can't check."
        );
    }

    #[test]
    fn no_candidate_path_is_an_explained_failure() {
        let s = Setup::new(&["root.pem"], &[]);
        let input = s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01"));
        let r = validate_paths(Vec::new(), &input, &revocation::ValidationCache::default());
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(r.certs.len(), 1);
        assert_eq!(r.certs[0].link, Some(LinkStatus::IssuerNotFound));
        assert_eq!(r.certs[0].source, "target");
    }

    #[test]
    fn revocation_require_is_never_a_silent_pass() {
        let s = Setup::new(&["root.pem"], &["int.pem"]);
        let mut input = s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01"));
        input.revocation = RevocationMode::Require;
        assert_ne!(validate(&input).verdict, Verdict::Valid);
    }

    #[test]
    fn explanations_escape_certificate_text() {
        let mut c = leaf();
        let evil = crate::name::encode_for_test(&[&[("2.5.4.3", 0x0c, "Evil\nCA")]]);
        c.issuer = crate::name::Name::from_der(&evil).unwrap();
        let r = run_cert(c, vec![cert("root.pem")]);
        let e = expl(&r, 0, CheckKind::Issuer);
        assert!(!e.contains('\n'), "{e}");
        assert!(
            e.starts_with("No issuer certificate was found for CN=Evil\\0ACA."),
            "{e}"
        );
    }

    #[test]
    fn report_text_escapes_certificate_names() {
        // Final review M9 (a): a hostile CN and issuer in the [n], Subject
        // and Issuer lines, and a hostile SAN when there is no CN.
        let name = |cn: &str| {
            crate::name::Name::from_der(&crate::name::encode_for_test(&[&[("2.5.4.3", 0x0c, cn)]]))
                .unwrap()
        };
        let mut c = leaf();
        c.subject = name("Evil\nPASS");
        c.issuer = name("Evil\nIssuer");
        let txt = crate::report::to_text(&run_cert(c, vec![cert("root.pem")]));
        assert!(txt.contains("\n[1] Evil\\0APASS (Leaf)\n"), "{txt}");
        assert!(txt.contains("\n    Subject: CN=Evil\\0APASS\n"), "{txt}");
        assert!(txt.contains("\n    Issuer: CN=Evil\\0AIssuer\n"), "{txt}");
        assert!(!txt.contains("\nPASS"), "{txt}");

        let mut c = leaf();
        c.subject = crate::name::Name::from_der(&crate::name::encode_for_test(&[])).unwrap();
        let san = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == crate::oids::SUBJECT_ALT_NAME)
            .unwrap();
        san.value = vec![
            0x30, 0x0b, 0x82, 0x09, b'e', b'v', b'i', b'l', b'\n', b'P', b'A', b'S', b'S',
        ];
        let txt = crate::report::to_text(&run_cert(c, vec![cert("root.pem")]));
        assert!(txt.contains("\n[1] evil\\0APASS (Leaf)\n"), "{txt}");
        assert!(!txt.contains("\nPASS"), "{txt}");
    }

    #[test]
    fn report_text_for_missing_issuer() {
        let r = run_anchors("leaf.pem", &["root.pem"], &[]);
        let fp = crate::cert::colon_hex(&cert("leaf.pem").fingerprint_sha256());
        let want = format!(
            "Rusty ASN.1 validation report\n\
             Validated at: 2026-06-01 00:00:00 UTC\n\
             Purpose: Any purpose\n\
             Trust anchors: Test anchors\n\
             Result: Validation failed. The certificate has a problem.\n\
             \n\
             [1] api.example.test (Leaf)\n    \
             Subject: CN=api.example.test, O=Rusty ASN.1 Tests, C=US\n    \
             Issuer: CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US\n    \
             SHA-256: {fp}\n    \
             Source: target\n    \
             FAIL         Issuer: No issuer certificate was found for CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US. Add it to the file, open it, or fetch it online.\n    \
             PASS         Validity: Valid until 2045-01-01.\n    \
             NOT CHECKED  Signature: The issuer wasn't found, so the signature can't be checked.\n    \
             NOT CHECKED  Revocation: Revocation checking is off.\n"
        );
        assert_eq!(crate::report::to_text(&r), want);
    }

    #[test]
    fn report_text_separates_certificates() {
        let txt = crate::report::to_text(&run("leaf.pem", Purpose::Any, None, t("2026-06-01")));
        assert!(txt.contains("\n\n[1] api.example.test (Leaf)\n"), "{txt}");
        assert!(
            txt.contains("\n\n[2] Rusty Test Issuing CA (Intermediate CA)\n"),
            "{txt}"
        );
        assert!(
            txt.contains("\n\n[3] Rusty Test Root CA (Trust anchor)\n"),
            "{txt}"
        );
        assert!(txt.contains("    Source: Test anchors\n"), "{txt}");
        assert!(
            txt.ends_with("Rusty Test Root CA is one of your trust anchors (Test anchors).\n"),
            "{txt}"
        );
        let untrusted =
            crate::report::to_text(&run_anchors("leaf.pem", &[], &["int.pem", "root.pem"]));
        assert!(
            untrusted.contains("[3] Rusty Test Root CA (Root)\n"),
            "{untrusted}"
        );
    }

    #[test]
    fn purpose_ids_round_trip() {
        for p in Purpose::ALL {
            assert_eq!(Purpose::from_id(p.id()), Some(p));
        }
        assert_eq!(Purpose::from_id("nope"), None);
        assert_eq!(Purpose::Any.label(), "Any purpose");
    }

    #[test]
    fn report_text_header() {
        let txt = crate::report::to_text(&run(
            "leaf.pem",
            Purpose::TlsServer,
            Some("api.example.test"),
            t("2026-06-01"),
        ));
        assert!(txt.starts_with("Rusty ASN.1 validation report\nValidated at: 2026-06-01 00:00:00 UTC\nPurpose: TLS server\nHostname: api.example.test\n"));
        assert!(txt.contains(
            "PASS         Signature: Signed by Rusty Test Issuing CA (ecdsa-with-SHA384).\n"
        ));
    }

    #[test]
    fn report_shows_a_hostname_only_for_purposes_that_check_it() {
        // Final review M1: only TLS server checks the hostname.
        let r = run("leaf.pem", Purpose::Any, Some("evil.test"), t("2026-06-01"));
        let txt = crate::report::to_text(&r);
        assert!(!txt.contains("Hostname:"), "{txt}");
        let r = run("leaf.pem", Purpose::TlsServer, None, t("2026-06-01"));
        let txt = crate::report::to_text(&r);
        assert!(txt.contains("\nHostname: (none)\n"), "{txt}");
    }

    #[test]
    fn report_escapes_source_and_anchor_labels() {
        let mut r = run("leaf.pem", Purpose::Any, None, t("2026-06-01"));
        r.anchors_label = "evil\nanchors".to_string();
        r.certs[1].source = "http://evil.test/\nPASS".to_string();
        let txt = crate::report::to_text(&r);
        assert!(txt.contains("Trust anchors: evil\\0Aanchors\n"), "{txt}");
        assert!(
            txt.contains("    Source: http://evil.test/\\0APASS\n"),
            "{txt}"
        );
    }

    #[test]
    fn trust_anchor_text_escapes_the_label() {
        let anchors = TrustAnchors::new("evil\nanchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let s = Setup { anchors, pool };
        let r = validate(&s.input(cert("leaf.pem"), Purpose::Any, t("2026-06-01")));
        assert_eq!(
            expl(&r, 2, CheckKind::TrustAnchor),
            "Rusty Test Root CA is one of your trust anchors (evil\\0Aanchors)."
        );
    }
}
