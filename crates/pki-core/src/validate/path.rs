//! The RFC 5280 §6.1 path validation state machine.
//!
//! `P[1..n]` is the path from the certificate the anchor issued down to the
//! target. Each certificate gets its own list of checks; anything that can't
//! be checked is `Unsupported`, never a pass.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::alg::signature_algorithm_name;
use crate::build::CandidatePath;
use crate::cert::{Certificate, Extension};
use crate::ext::{self, eku_text, ext_name};
use crate::key::{DsaParams, KeyKind, Spki, dsa_params};
use crate::name::{Name, sanitize_text};
use crate::oids;
use crate::sig::{MAX_CERT_SIGNATURE_CHECKS, SigOutcome, SignatureCache};
use crate::time;

use super::names::{self, NameConstraintState};
use super::policy::PolicyState;
use super::revocation::ValidationCache;
use super::{
    CertReport, Check, CheckKind, LinkStatus, Purpose, RevocationMode, Status, ValidationInput,
    ValidationResult, ValidityState, Verdict, revocation,
};

/// Extensions the validator enforces (or, for policyMappings,
/// policyConstraints and inhibitAnyPolicy, reports as Unsupported). Only
/// these may be critical without a check of their own.
const ENFORCED: [const_oid::ObjectIdentifier; 10] = [
    oids::BASIC_CONSTRAINTS,
    oids::KEY_USAGE,
    oids::EXT_KEY_USAGE,
    oids::SUBJECT_ALT_NAME,
    oids::NAME_CONSTRAINTS,
    oids::CERTIFICATE_POLICIES,
    oids::POLICY_MAPPINGS,
    oids::POLICY_CONSTRAINTS,
    oids::INHIBIT_ANY_POLICY,
    oids::CRL_DISTRIBUTION_POINTS,
];

/// Extensions RFC 5280 says MUST be non-critical; marked critical, they fail.
const NEVER_CRITICAL: [const_oid::ObjectIdentifier; 3] = [
    oids::AUTHORITY_KEY_IDENTIFIER,
    oids::SUBJECT_KEY_IDENTIFIER,
    oids::SUBJECT_DIRECTORY_ATTRIBUTES,
];

/// Extensions that are read but not enforced; marked critical, they make
/// the certificate Unsupported.
const NOT_ENFORCED: [const_oid::ObjectIdentifier; 5] = [
    oids::FRESHEST_CRL,
    oids::ISSUER_ALT_NAME,
    oids::AUTHORITY_INFO_ACCESS,
    oids::SUBJECT_INFO_ACCESS,
    oids::PRIVATE_KEY_USAGE_PERIOD,
];

/// Policy extensions whose processing Rusty ASN.1 doesn't implement.
const UNSUPPORTED_POLICY: [const_oid::ObjectIdentifier; 3] = [
    oids::POLICY_MAPPINGS,
    oids::POLICY_CONSTRAINTS,
    oids::INHIBIT_ANY_POLICY,
];

/// Key usage bit for keyCertSign.
const KEY_CERT_SIGN: u8 = 5;

/// The state carried from one certificate to the next (RFC 5280 §6.1.2).
struct State<'a> {
    /// The certificate whose key signs the next one (the anchor at first).
    issuer: &'a Arc<Certificate>,
    working_dsa: Option<DsaParams>,
    max_path_length: usize,
    /// The CA whose pathLenConstraint set `max_path_length`, and its value.
    path_len_origin: Option<(String, u32)>,
    names: NameConstraintState,
    policy: PolicyState,
    policy_unsupported: bool,
}

impl<'a> State<'a> {
    fn working_key(&self) -> &'a Spki {
        &self.issuer.spki
    }

    fn working_issuer(&self) -> &'a Name {
        &self.issuer.subject
    }
}

pub(crate) fn validate_path_at(
    path: &CandidatePath,
    input: &ValidationInput,
    depth: u8,
    cache: &ValidationCache,
) -> ValidationResult {
    let anchors_label = input.anchors.label().to_string();
    // P[1..n]: from the certificate below the anchor down to the target.
    let chain: Vec<(&Arc<Certificate>, &str)> = path
        .certs
        .iter()
        .enumerate()
        .map(|(i, c)| (c, path.sources.get(i).map_or("", String::as_str)))
        .rev()
        .collect();
    let n = chain.len();
    let anchor = path.anchor.as_ref();
    let mut result = ValidationResult {
        verdict: Verdict::Invalid,
        certs: Vec::new(),
        anchored: anchor.is_some(),
        time: input.time,
        purpose: input.purpose,
        hostname: input.hostname.clone(),
        anchors_label: anchors_label.clone(),
    };
    let Some(top) = anchor.or(chain.first().map(|(c, _)| *c)) else {
        // Nothing to validate: never a pass.
        return result;
    };
    let mut state = State {
        issuer: top,
        working_dsa: dsa_params(&top.spki),
        max_path_length: n,
        path_len_origin: None,
        names: NameConstraintState::new(),
        policy: PolicyState::new(&input.policy),
        policy_unsupported: false,
    };
    // Like OpenSSL and Go, the anchor's own name constraints bind the path:
    // ignoring them would pass names the root's owner ruled out.
    // An anchor's unreadable constraints can't be ignored either.
    let mut anchor_nc_unreadable = false;
    if let Some(a) = anchor {
        match a.name_constraints() {
            Ok(Some(nc)) => state.names.add(&a.display_name(), &nc),
            Ok(None) => {}
            Err(_) => anchor_nc_unreadable = true,
        }
    }

    let mut reports = Vec::with_capacity(n + 1);
    for (i, (cert, source)) in chain.iter().enumerate() {
        let c: &Certificate = cert;
        let mut checks = Vec::new();
        let link = if i == 0 && anchor.is_none() {
            topmost_without_anchor(c, input, &cache.signatures, &mut checks)
        } else {
            linked_to_issuer(c, &state, input, anchor, depth, cache, &mut checks)
        };
        checks.push(validity_check(c, input.time));

        // RFC 5280 §6.1.3 b–c skip self-issued certificates except the target.
        if (i + 1 == n || !c.is_self_issued())
            && let Some(check) = state.names.check(c)
        {
            checks.push(check);
        }
        if !state.policy_unsupported {
            state.policy.apply(c.policies().ok().flatten().as_deref());
        }
        if extension_checks(c, &mut checks) {
            state.policy_unsupported = true;
        }

        if i + 1 < n {
            ca_checks(
                c,
                &chain[i + 1..n - 1],
                &mut state,
                input.purpose,
                &mut checks,
            );
            if let Ok(Some(nc)) = c.name_constraints() {
                state.names.add(&c.display_name(), &nc);
            }
            if c.spki.algorithm.oid == oids::DSA {
                // A DSA key without parameters inherits its issuer's.
                if c.spki.algorithm.params.is_some() {
                    state.working_dsa = dsa_params(&c.spki);
                }
            } else {
                state.working_dsa = None;
            }
            state.issuer = cert;
        } else {
            target_checks(c, input, &mut checks);
            if !state.policy_unsupported
                && let Some(check) = state.policy.finish()
            {
                checks.push(check);
            }
        }

        reports.push(report(
            cert,
            source.to_string(),
            false,
            checks,
            link,
            input.time,
        ));
    }
    reports.reverse();

    if let Some(a) = anchor {
        let mut checks = vec![validity_check(a, input.time), trust_anchor_check(a, input)];
        if anchor_nc_unreadable && n > 0 {
            checks.push(Check::new(
                CheckKind::NameConstraints,
                Status::Fail,
                format!(
                    "{}'s name constraints extension can't be read, so the names below it can't be checked.",
                    a.display_name()
                ),
            ));
        }
        if n == 0 {
            // The target is itself an anchor: trusting it says nothing about
            // what it may be used for, so it still gets the target checks.
            let policy_unsupported = extension_checks(a, &mut checks);
            target_checks(a, input, &mut checks);
            // Nothing above an anchor issues CRLs for it; say so rather than
            // let the report imply revocation was checked.
            if input.revocation != RevocationMode::Off {
                checks.push(Check::new(
                    CheckKind::Revocation,
                    Status::NotChecked,
                    "Trust anchors aren't checked for revocation.",
                ));
            }
            if !policy_unsupported {
                state.policy.apply(a.policies().ok().flatten().as_deref());
                if let Some(check) = state.policy.finish() {
                    checks.push(check);
                }
            }
        }
        reports.push(report(a, anchors_label, true, checks, None, input.time));
    }

    result.verdict = Verdict::of(&reports);
    result.certs = reports;
    result
}

/// Whether the anchor may vouch for the purpose. The OS trust store lists
/// roots trusted for websites, so its roots anchor only TLS and any-purpose
/// validation (ruling F-c); for other purposes that can't be checked.
fn trust_anchor_check(a: &Certificate, input: &ValidationInput) -> Check {
    let tls = matches!(
        input.purpose,
        Purpose::TlsServer | Purpose::TlsClient | Purpose::Any
    );
    if !tls && input.anchors.is_tls_only(a) {
        return Check::new(
            CheckKind::TrustAnchor,
            Status::Unsupported,
            format!(
                "{} comes from the system trust store, which lists roots trusted for websites. To check {} certificates, choose a trust anchor file.",
                a.display_name(),
                input.purpose.label().to_lowercase()
            ),
        );
    }
    Check::new(
        CheckKind::TrustAnchor,
        Status::Pass,
        format!(
            "{} is one of your trust anchors ({}).",
            a.display_name(),
            sanitize_text(input.anchors.label())
        ),
    )
}

fn report(
    cert: &Arc<Certificate>,
    source: String,
    is_anchor: bool,
    mut checks: Vec<Check>,
    link: Option<LinkStatus>,
    time: DateTime<Utc>,
) -> CertReport {
    checks.sort_by_key(|c| c.kind as u8);
    CertReport {
        cert: cert.clone(),
        source,
        is_anchor,
        checks,
        link,
        validity: ValidityState::at(cert, time),
    }
}

/// Steps 1, 3 and 4 for a certificate whose issuer is known.
fn linked_to_issuer(
    c: &Certificate,
    state: &State,
    input: &ValidationInput,
    anchor: Option<&Arc<Certificate>>,
    depth: u8,
    cache: &ValidationCache,
    checks: &mut Vec<Check>,
) -> Option<LinkStatus> {
    let (check, link) = signature_check(
        c,
        state.working_key(),
        state.working_dsa.as_ref(),
        &state.issuer.display_name(),
        &cache.signatures,
    );
    checks.push(check);
    if !c.issuer.matches(state.working_issuer()) {
        checks.push(Check::new(
            CheckKind::Issuer,
            Status::Fail,
            format!(
                "Issued by {}, but the certificate above it is {}.",
                c.issuer.display(),
                state.working_issuer().display()
            ),
        ));
    }
    checks.push(revocation::check(
        c,
        state.working_key(),
        Some(state.issuer),
        state.working_dsa.as_ref(),
        input,
        anchor,
        depth,
        cache,
    ));
    Some(link)
}

/// Steps 1, 3 and 4 for the top of a partial path, which no anchor issued.
fn topmost_without_anchor(
    c: &Certificate,
    input: &ValidationInput,
    sigs: &SignatureCache,
    checks: &mut Vec<Check>,
) -> Option<LinkStatus> {
    let link = if c.is_self_issued() {
        let (check, _) = signature_check(c, &c.spki, None, &c.display_name(), sigs);
        checks.push(check);
        checks.push(Check::new(
            CheckKind::TrustAnchor,
            Status::Fail,
            format!(
                "{} is a self-signed root that isn't one of your trust anchors.",
                c.display_name()
            ),
        ));
        None
    } else {
        checks.push(Check::new(
            CheckKind::Issuer,
            Status::Fail,
            format!(
                "No issuer certificate was found for {}. Add it to the file, open it, or fetch it online.",
                c.issuer.display()
            ),
        ));
        checks.push(Check::new(
            CheckKind::Signature,
            Status::NotChecked,
            "The issuer wasn't found, so the signature can't be checked.",
        ));
        Some(LinkStatus::IssuerNotFound)
    };
    let text = match input.revocation {
        RevocationMode::Off => "Revocation checking is off.",
        _ => "No trusted issuer was found, so revocation can't be checked.",
    };
    checks.push(Check::new(CheckKind::Revocation, Status::NotChecked, text));
    link
}

/// Step 1: the signature on `c`, checked with its issuer's key, through the
/// validation's signature cache. A spent verification budget is a limit,
/// never a pass.
fn signature_check(
    c: &Certificate,
    key: &Spki,
    dsa: Option<&DsaParams>,
    issuer_name: &str,
    sigs: &SignatureCache,
) -> (Check, LinkStatus) {
    let check = |status, text: String| Check::new(CheckKind::Signature, status, text);
    if c.tbs_signature_alg != c.signature_alg {
        return (
            check(
                Status::Fail,
                "The signature algorithm inside the certificate doesn't match the outer one."
                    .into(),
            ),
            LinkStatus::SignatureInvalid,
        );
    }
    if c.signature_unused_bits != 0 {
        return (
            check(
                Status::Fail,
                "The signature is malformed: its BIT STRING has unused bits.".into(),
            ),
            LinkStatus::SignatureInvalid,
        );
    }
    if matches!(key.kind(), KeyKind::Unknown { .. }) {
        return (
            check(
                Status::Unsupported,
                format!(
                    "Rusty ASN.1 can't use {issuer_name}'s public key ({}), so the signature can't be checked.",
                    key.describe()
                ),
            ),
            LinkStatus::SignatureUnsupported,
        );
    }
    let Some(outcome) = sigs.verify_cert(c, key, dsa) else {
        return (
            check(
                Status::Unsupported,
                format!(
                    "Rusty ASN.1 reached a limit before it could check this signature: it checks at most {MAX_CERT_SIGNATURE_CHECKS} certificate signatures in one validation."
                ),
            ),
            LinkStatus::SignatureUnsupported,
        );
    };
    match outcome {
        SigOutcome::Valid => (
            check(
                Status::Pass,
                format!(
                    "Signed by {issuer_name} ({}).",
                    signature_algorithm_name(&c.signature_alg)
                ),
            ),
            LinkStatus::SignatureVerified,
        ),
        SigOutcome::Invalid => (
            check(
                Status::Fail,
                format!("The signature doesn't match {issuer_name}'s public key."),
            ),
            LinkStatus::SignatureInvalid,
        ),
        SigOutcome::Unsupported(msg) => (
            check(Status::Unsupported, msg),
            LinkStatus::SignatureUnsupported,
        ),
    }
}

/// Step 2: the validity period at the validation time.
fn validity_check(c: &Certificate, at: DateTime<Utc>) -> Check {
    let (status, text) = match ValidityState::at(c, at) {
        ValidityState::NotYetValid => (
            Status::Fail,
            format!("Not valid until {}.", time::display(c.not_before)),
        ),
        ValidityState::Expired => {
            let ago = match (at - c.not_after).num_days() {
                0 => "less than a day ago".to_string(),
                1 => "1 day ago".to_string(),
                d => format!("{d} days ago"),
            };
            (
                Status::Fail,
                format!("Expired on {}, {ago}.", time::display(c.not_after)),
            )
        }
        ValidityState::Current => (
            Status::Pass,
            format!("Valid until {}.", c.not_after.format("%Y-%m-%d")),
        ),
    };
    Check::new(CheckKind::Validity, status, text)
}

/// Whether a processed extension decodes. A malformed SKI or AKI is never
/// treated as processed.
fn readable(c: &Certificate, e: &Extension) -> bool {
    let oid = e.oid;
    if oid == oids::BASIC_CONSTRAINTS {
        c.basic_constraints().is_ok()
    } else if oid == oids::KEY_USAGE {
        c.key_usage().is_ok()
    } else if oid == oids::EXT_KEY_USAGE {
        c.ext_key_usage().is_ok()
    } else if oid == oids::SUBJECT_ALT_NAME {
        c.subject_alt_names().is_ok()
    } else if oid == oids::ISSUER_ALT_NAME {
        c.issuer_alt_names().is_ok()
    } else if oid == oids::NAME_CONSTRAINTS {
        c.name_constraints().is_ok()
    } else if oid == oids::CERTIFICATE_POLICIES {
        c.policies().is_ok()
    } else if oid == oids::CRL_DISTRIBUTION_POINTS {
        c.crl_distribution_points().is_ok()
    } else if oid == oids::AUTHORITY_INFO_ACCESS {
        c.authority_info_access().is_ok()
    } else if oid == oids::SUBJECT_KEY_IDENTIFIER {
        c.subject_key_id().is_some()
    } else {
        ext::describe(e).error.is_none()
    }
}

/// Why the critical flag of a certificate's extension is a problem for the
/// validator, as a display-ready sentence; `None` when it isn't critical or the
/// validator enforces it. Agrees with `extension_checks`.
pub fn critical_problem(e: &Extension) -> Option<&'static str> {
    if !e.critical {
        None
    } else if NEVER_CRITICAL.contains(&e.oid) {
        Some(
            "RFC 5280 doesn't allow this extension to be critical, so a certificate with it fails validation.",
        )
    } else if NOT_ENFORCED.contains(&e.oid) || UNSUPPORTED_POLICY.contains(&e.oid) {
        Some(
            "Rusty ASN.1 doesn't check this critical extension, so a certificate with it can't be fully checked.",
        )
    } else if ENFORCED.contains(&e.oid) {
        None
    } else {
        Some(
            "Rusty ASN.1 doesn't understand this critical extension, so a certificate with it fails validation.",
        )
    }
}

/// Step 6: extension checks. Returns whether the certificate uses a policy
/// extension Rusty ASN.1 doesn't process.
fn extension_checks(c: &Certificate, checks: &mut Vec<Check>) -> bool {
    let fail = |text: String| Check::new(CheckKind::CriticalExtensions, Status::Fail, text);
    if c.version < 3 && !c.extensions.is_empty() {
        checks.push(fail(format!(
            "This is a version {} certificate, but only version 3 certificates can have extensions.",
            c.version
        )));
    }
    let mut policy_unsupported = false;
    for e in &c.extensions {
        let label = ext_name(&e.oid).map_or_else(|| e.oid.to_string(), str::to_string);
        let known = ENFORCED.contains(&e.oid)
            || NEVER_CRITICAL.contains(&e.oid)
            || NOT_ENFORCED.contains(&e.oid);
        if !known {
            if e.critical {
                checks.push(fail(format!(
                    "Has a critical {label} extension that Rusty ASN.1 doesn't understand."
                )));
            }
            continue;
        }
        // A known extension must decode, critical or not.
        if !readable(c, e) {
            checks.push(fail(format!("The {label} extension can't be read.")));
            continue;
        }
        if e.critical && NEVER_CRITICAL.contains(&e.oid) {
            checks.push(fail(format!(
                "The {label} extension is marked critical, which RFC 5280 doesn't allow."
            )));
        } else if e.critical && e.oid == oids::FRESHEST_CRL {
            checks.push(Check::new(
                CheckKind::CriticalExtensions,
                Status::Unsupported,
                format!("Rusty ASN.1 can't check delta CRLs, which the critical {label} extension points to."),
            ));
        } else if e.critical && NOT_ENFORCED.contains(&e.oid) {
            checks.push(Check::new(
                CheckKind::CriticalExtensions,
                Status::Unsupported,
                format!("Rusty ASN.1 doesn't check the critical {label} extension."),
            ));
        }
        if UNSUPPORTED_POLICY.contains(&e.oid) {
            policy_unsupported = true;
            checks.push(Check::new(
                CheckKind::Policies,
                Status::Unsupported,
                format!("Uses {label}, which Rusty ASN.1 doesn't check."),
            ));
        }
    }
    policy_unsupported
}

fn count_ca(m: usize) -> String {
    match m {
        0 => "no CA below it".to_string(),
        1 => "1 CA below it".to_string(),
        m => format!("{m} CAs below it"),
    }
}

/// Steps 7 to 10 for a CA certificate. `below` are the intermediates under it
/// (not the target).
fn ca_checks(
    c: &Certificate,
    below: &[(&Arc<Certificate>, &str)],
    state: &mut State,
    purpose: Purpose,
    checks: &mut Vec<Check>,
) {
    let name = c.display_name();
    let bc = c.basic_constraints();
    // An unreadable extension has already failed under CriticalExtensions.
    match &bc {
        Ok(None) => checks.push(Check::new(
            CheckKind::BasicConstraints,
            Status::Fail,
            format!("{name} issues certificates but has no basic constraints extension saying it is a CA."),
        )),
        Ok(Some(bc)) if !bc.ca => checks.push(Check::new(
            CheckKind::BasicConstraints,
            Status::Fail,
            format!("{name} issues certificates but its basic constraints say it isn't a CA."),
        )),
        Ok(Some(bc)) => {
            let text = match bc.path_len {
                Some(k) => {
                    let cas = below.iter().filter(|(b, _)| !b.is_self_issued()).count();
                    format!("CA, pathLenConstraint {k}, and {}.", count_ca(cas))
                }
                None => "CA, no path length limit.".to_string(),
            };
            checks.push(Check::new(CheckKind::BasicConstraints, Status::Pass, text));
        }
        Err(_) => {}
    }

    if !c.is_self_issued() {
        if state.max_path_length == 0 {
            let text = match &state.path_len_origin {
                Some((origin, 0)) => {
                    format!("{origin} has pathLenConstraint 0 but issues another CA.")
                }
                Some((origin, 1)) => {
                    format!(
                        "{origin} has pathLenConstraint 1, but more than 1 CA certificate follows it."
                    )
                }
                Some((origin, k)) => format!(
                    "{origin} has pathLenConstraint {k}, but more than {k} CA certificates follow it."
                ),
                None => "The path has more CA certificates than it allows.".to_string(),
            };
            checks.push(Check::new(CheckKind::PathLength, Status::Fail, text));
        }
        state.max_path_length = state.max_path_length.saturating_sub(1);
    }
    if let Ok(Some(bc)) = &bc
        && let Some(k) = bc.path_len
        && (k as usize) < state.max_path_length
    {
        state.max_path_length = k as usize;
        state.path_len_origin = Some((name.clone(), k));
    }

    if let Ok(Some(ku)) = c.key_usage()
        && !ku.has(KEY_CERT_SIGN)
    {
        checks.push(Check::new(
            CheckKind::KeyUsage,
            Status::Fail,
            format!("{name} isn't allowed to sign certificates: its key usage lacks certificate signing."),
        ));
    }

    if let Some(wanted) = purpose.eku()
        && let Ok(Some(ekus)) = c.ext_key_usage()
        && !ekus.contains(&wanted)
        && !ekus.contains(&oids::ANY_EXTENDED_KEY_USAGE)
    {
        checks.push(Check::new(
            CheckKind::ExtendedKeyUsage,
            Status::Fail,
            format!(
                "{name} limits the certificates below it to {}, which doesn't include {}.",
                eku_labels(&ekus),
                purpose.label()
            ),
        ));
    }
}

fn eku_labels(ekus: &[const_oid::ObjectIdentifier]) -> String {
    ekus.iter().map(eku_text).collect::<Vec<_>>().join(", ")
}

/// The key usage bits (bit `i` is RFC 5280 bit `i`) that allow each purpose.
fn usage_mask(purpose: Purpose) -> u16 {
    const DIGITAL_SIGNATURE: u16 = 1 << 0;
    const NON_REPUDIATION: u16 = 1 << 1;
    const KEY_ENCIPHERMENT: u16 = 1 << 2;
    const KEY_AGREEMENT: u16 = 1 << 4;
    match purpose {
        Purpose::TlsServer | Purpose::TlsClient => {
            DIGITAL_SIGNATURE | KEY_ENCIPHERMENT | KEY_AGREEMENT
        }
        Purpose::CodeSigning => DIGITAL_SIGNATURE,
        Purpose::Email => DIGITAL_SIGNATURE | NON_REPUDIATION | KEY_ENCIPHERMENT,
        Purpose::Any => 0,
    }
}

/// Steps 12 to 14 for the target (RFC 5280 §6.1.5).
fn target_checks(c: &Certificate, input: &ValidationInput, checks: &mut Vec<Check>) {
    let purpose = input.purpose;
    let Some(wanted) = purpose.eku() else {
        return;
    };
    let label = purpose.label();

    if let Ok(Some(ku)) = c.key_usage() {
        let all = ku.labels();
        let allowed = ext::KeyUsage(ku.0 & usage_mask(purpose)).labels();
        let check = if allowed.is_empty() {
            let has = if all.is_empty() {
                "no usages".to_string()
            } else {
                all.join(", ")
            };
            Check::new(
                CheckKind::KeyUsage,
                Status::Fail,
                format!("Key usage doesn't allow {label}: it has {has}."),
            )
        } else {
            Check::new(
                CheckKind::KeyUsage,
                Status::Pass,
                format!("{} is allowed.", allowed.join(", ")),
            )
        };
        checks.push(check);
    }

    match c.ext_key_usage() {
        Ok(None) => checks.push(Check::new(
            CheckKind::ExtendedKeyUsage,
            Status::Pass,
            "No extended key usage, so every purpose is allowed.",
        )),
        Ok(Some(ekus))
            if ekus.contains(&wanted) || ekus.contains(&oids::ANY_EXTENDED_KEY_USAGE) =>
        {
            checks.push(Check::new(
                CheckKind::ExtendedKeyUsage,
                Status::Pass,
                format!("{label} is allowed."),
            ))
        }
        Ok(Some(ekus)) => checks.push(Check::new(
            CheckKind::ExtendedKeyUsage,
            Status::Fail,
            format!(
                "Extended key usage doesn't include {label}: it has {}.",
                eku_labels(&ekus)
            ),
        )),
        // Already failed under CriticalExtensions.
        Err(_) => {}
    }

    if purpose.uses_hostname() {
        checks.push(match &input.hostname {
            None => Check::new(
                CheckKind::Hostname,
                Status::NotChecked,
                "No hostname was given.",
            ),
            Some(host) => names::hostname_check(c, host),
        });
    }
}
