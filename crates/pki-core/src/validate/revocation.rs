//! Revocation checks (RFC 5280 §6.3) with complete CRLs, after any OCSP
//! answer fetched for the certificate.
//!
//! Fails closed: a CRL is used only when its scope, freshness, critical
//! extensions and signature all check out. Delta CRLs, indirect CRLs and
//! CRLs partitioned by reason are `Unsupported`, never a pass, and under
//! `Require` a missing, stale or unusable CRL is a failure.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use const_oid::ObjectIdentifier;

use crate::build::{
    BuildLimit, BuildOptions, DEFAULT_MAX_DEPTH, DEFAULT_MAX_PATHS, DEFAULT_MAX_STEPS,
    DEFAULT_MAX_VERIFICATIONS, build_paths_with,
};
use crate::cert::{Certificate, Extension};
use crate::crl::{Crl, RevocationReason};
use crate::ext::{GeneralName, Idp, ext_name};
use crate::key::{DsaParams, Spki};
use crate::name::{Name, NameKey, sanitize_controls, sanitize_text};
use crate::ocsp::OcspStatus;
use crate::oids;
use crate::sig::{self, SigOutcome, SignatureCache};
use crate::store::TrustAnchors;
use crate::time;

use super::path::validate_path_at;
use super::{
    Check, CheckKind, PolicyInput, Purpose, RevocationMode, Status, ValidationInput,
    ValidationResult, Verdict,
};

/// Key usage bit for cRLSign.
const CRL_SIGN: u8 = 6;

/// At most this many separate CRL signing certificates are tried per CRL, so
/// a bundle of look-alike certificates can't multiply the work.
const MAX_SIGNERS: usize = 8;

/// Rule (b) runs while validating at depths below this. A separate signer's
/// path is validated one level deeper, revocation included (RFC 5280
/// §6.3.3 (f)), so a path with a CA key rollover under another rollover
/// (PKITS 4.6.17, 4.12.9) needs two levels. The work stays within the
/// per-validation caps below.
const MAX_SIGNER_DEPTH: u8 = 2;

/// Completes "The CRL from {issuer} …" when the CRL's separate signer
/// validates only as Unsupported.
const SIGNER_PATH_UNSUPPORTED: &str =
    "is signed by a separate CRL signing certificate whose path uses features";

/// Completes "The CRL from {issuer} …" when the CRL's separate signer is
/// genuine (its key verifies the CRL) but its own revocation status can't be
/// established.
const SIGNER_STATUS_UNKNOWN: &str =
    "relies on a separate CRL signing certificate that may itself be revoked";

/// Work caps for one validation (all its paths and CRL signer validations).
/// Hitting one fails closed: the CRLs left unchecked make the result
/// "can't be used", never a pass.
///
/// Distinct CRLs that cover one certificate and are checked for it.
const MAX_CRLS_PER_ISSUER: usize = 16;
/// CRL signature verifications, by the issuer's key or a separate signer's.
const MAX_CRL_SIGNATURE_CHECKS: usize = 128;
/// Separate CRL signer candidates tried.
const MAX_SIGNER_ATTEMPTS: usize = 16;

/// CRL extensions the revocation checks understand.
const UNDERSTOOD_CRL_EXTENSIONS: [ObjectIdentifier; 7] = [
    oids::AUTHORITY_KEY_IDENTIFIER,
    oids::CRL_NUMBER,
    oids::ISSUER_ALT_NAME,
    oids::ISSUING_DISTRIBUTION_POINT,
    oids::DELTA_CRL_INDICATOR,
    oids::FRESHEST_CRL,
    oids::EXPIRED_CERTS_ON_CRL,
];

/// Whether a CRL covers a certificate (RFC 5280 §6.3.3 (b)).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Covers,
    DoesNotCover,
    /// The CRL is of a kind Rusty ASN.1 can't check; the text completes
    /// "The CRL from {issuer} …".
    Unsupported(&'static str),
}

/// The CRL's issuing distribution point extension can't be decoded.
struct UnreadableIdp;

/// Whether `crl` covers `cert`, for tests. A CRL whose issuing distribution
/// point can't be read is reported as unsupported here; [`check`] goes
/// through `scope_of` instead, which keeps that case apart as an unusable
/// CRL.
#[cfg(test)]
fn crl_scope(crl: &Crl, cert: &Certificate) -> Scope {
    scope_of(crl, &distribution_point_names(cert), is_ca(cert)).unwrap_or(Scope::Unsupported(
        "has an issuing distribution point extension that can't be read",
    ))
}

/// Steps 1–3 of the scope rules, then [`idp_scope`].
fn scope_of(crl: &Crl, dp_names: &[GeneralName], is_ca: bool) -> Result<Scope, UnreadableIdp> {
    if crl.is_delta() {
        return Ok(Scope::Unsupported("is a delta CRL"));
    }
    if crl.extension(&oids::FRESHEST_CRL).is_some() {
        // Revocations newer than this CRL may sit in delta CRLs.
        return Ok(Scope::Unsupported("points to delta CRLs"));
    }
    if crl.has_certificate_issuer_entries() {
        return Ok(Scope::Unsupported("is an indirect CRL"));
    }
    match crl.issuing_distribution_point() {
        Err(_) => Err(UnreadableIdp),
        Ok(None) => Ok(Scope::Covers),
        Ok(Some(idp)) => Ok(idp_scope(&idp, dp_names, is_ca)),
    }
}

/// Steps 4–10 of the scope rules: whether a CRL with this issuing
/// distribution point covers a certificate with these distribution-point
/// names.
pub(crate) fn idp_scope(idp: &Idp, dp_names: &[GeneralName], is_ca: bool) -> Scope {
    if idp.indirect {
        return Scope::Unsupported("is an indirect CRL");
    }
    if idp.relative_name {
        return Scope::Unsupported("names its distribution point relative to the CRL issuer");
    }
    if let Some(names) = &idp.full_names
        && !names
            .iter()
            .any(|n| dp_names.iter().any(|d| same_name(n, d)))
    {
        return Scope::DoesNotCover;
    }
    if idp.only_user && is_ca {
        return Scope::DoesNotCover;
    }
    if idp.only_ca && !is_ca {
        return Scope::DoesNotCover;
    }
    if idp.only_attribute {
        return Scope::Unsupported("is limited to attribute certificates");
    }
    if idp.only_some_reasons {
        return Scope::Unsupported("covers only some revocation reasons");
    }
    Scope::Covers
}

/// Exact equality: directory names by RFC 5280 §7.1 comparison, everything
/// else byte for byte. URIs aren't case-folded: a false match would accept a
/// CRL that doesn't cover the certificate.
fn same_name(a: &GeneralName, b: &GeneralName) -> bool {
    match (a, b) {
        (GeneralName::Directory(x), GeneralName::Directory(y)) => x.matches(y),
        (GeneralName::Uri(x), GeneralName::Uri(y))
        | (GeneralName::Dns(x), GeneralName::Dns(y))
        | (GeneralName::Email(x), GeneralName::Email(y)) => x == y,
        (GeneralName::Ip(x), GeneralName::Ip(y)) => x == y,
        _ => false,
    }
}

/// The names a CRL's distribution point may use for `cert`: the fullNames of
/// its CRL distribution points, its issuer's name and its issuer alternative
/// names (RFC 5280 §6.3.2). Distribution points with a cRLIssuer or reasons
/// add nothing: they name indirect or partitioned CRLs, which aren't checked.
fn distribution_point_names(cert: &Certificate) -> Vec<GeneralName> {
    let mut names = Vec::new();
    if let Ok(Some(dps)) = cert.crl_distribution_points() {
        for dp in dps {
            if !dp.has_crl_issuer && !dp.has_reasons {
                names.extend(dp.names);
            }
        }
    }
    names.push(GeneralName::Directory(cert.issuer.clone()));
    if let Ok(Some(ian)) = cert.issuer_alt_names() {
        names.extend(ian);
    }
    names
}

fn is_ca(cert: &Certificate) -> bool {
    matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.ca)
}

/// Whether `cert`'s key usage, if it has one, allows signing CRLs. An
/// unreadable key usage allows nothing.
fn allows_crl_signing(cert: &Certificate) -> bool {
    match cert.key_usage() {
        Ok(None) => true,
        Ok(Some(ku)) => ku.has(CRL_SIGN),
        Err(_) => false,
    }
}

fn reason_text(reason: Option<RevocationReason>) -> &'static str {
    reason.map_or("no reason given", |r| r.label())
}

/// The revocation check for `cert`, a non-anchor certificate whose issuer is
/// known. `issuer_cert` is the certificate holding `issuer_key`; without it
/// the key alone never makes a CRL usable. `anchor` is `None` on a partial
/// path; `depth` is 0 except while validating a separate CRL signer.
/// `cache` is shared by the whole validation and bounds its CRL work.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    cert: &Certificate,
    issuer_key: &Spki,
    issuer_cert: Option<&Arc<Certificate>>,
    issuer_dsa: Option<&DsaParams>,
    input: &ValidationInput,
    anchor: Option<&Arc<Certificate>>,
    depth: u8,
    cache: &ValidationCache,
) -> Check {
    let result = |status, text: String| Check::new(CheckKind::Revocation, status, text);
    if input.revocation == RevocationMode::Off {
        return result(Status::NotChecked, "Revocation checking is off.".into());
    }

    // Step 2: OCSP answers for this certificate, checked against this
    // issuer's key; answers checked against any other key don't count. A
    // revocation from any responder settles it. A good answer still lets a
    // usable CRL that lists the certificate overrule it (step 5), and counts
    // only while it is current at the validation time (ruling F-f): it was
    // judged when fetched, perhaps for another time. Like a CRL entry, a
    // revocation dated after the validation time isn't one yet: such an
    // answer says the certificate was good then, and counts as good.
    let mut ocsp_note = None;
    let mut ocsp_good = None;
    if !input.ocsp.is_empty() {
        let fingerprint = cert.fingerprint_sha256();
        let issuer_spki = issuer_key.sha256();
        let answers = input
            .ocsp
            .iter()
            .filter(|e| e.cert_sha256 == fingerprint && e.issuer_spki_sha256 == issuer_spki);
        for e in answers {
            let url = sanitize_text(&e.url);
            match &e.outcome {
                Ok(OcspStatus::Revoked { time: at, reason }) if *at <= input.time => {
                    return Check::revoked(format!(
                        "Revoked on {} ({}), according to the OCSP responder at {url}.",
                        time::display(*at),
                        reason_text(*reason)
                    ));
                }
                Ok(_) if !e.is_current_at(input.time) => {
                    ocsp_note.get_or_insert_with(|| {
                        "its answer is out of date at the validation time".to_string()
                    });
                }
                Ok(OcspStatus::Good | OcspStatus::Revoked { .. }) => {
                    ocsp_good.get_or_insert(url);
                }
                Ok(OcspStatus::Unknown) => {
                    ocsp_note.get_or_insert_with(|| "it doesn't know this certificate".to_string());
                }
                Err(msg) => {
                    ocsp_note.get_or_insert_with(|| sanitize_controls(msg.trim_end_matches('.')));
                }
            }
        }
    }
    let issuer_label = issuer_cert.map_or_else(|| cert.issuer.display(), |c| c.display_name());
    let limit_reached = |limits: &[Limit]| {
        let reasons: Vec<String> = limits.iter().map(|l| l.reason()).collect();
        result(
            Status::Unsupported,
            format!(
                "Rusty ASN.1 reached a limit before it could check every CRL from {issuer_label}: {}.",
                reasons.join("; ")
            ),
        )
    };
    // A good OCSP answer stands unless a CRL whose signature verifies lists
    // the certificate (ruling T12-d), or a CRL judgement was cut short by a
    // limit (ruling T10-j): then it could hide a revocation.
    let ocsp_pass = |url: String, limits: &[Limit]| match verified_revocation(
        cert, issuer_key, issuer_dsa, input, cache,
    ) {
        Overrule::Revoked(check) => check,
        Overrule::CutShort(limit) => {
            let mut all = limits.to_vec();
            if !all.contains(&limit) {
                all.push(limit);
            }
            limit_reached(&all)
        }
        Overrule::Nothing if !limits.is_empty() => limit_reached(limits),
        Overrule::Nothing => result(
            Status::Pass,
            format!("Not revoked according to the OCSP responder at {url}."),
        ),
    };

    // Step 3: what Rusty ASN.1 can't check on the certificate itself. No CRL
    // can be used then, so a good OCSP answer stands.
    if let Some(text) = unsupported_feature(cert) {
        if let Some(url) = ocsp_good {
            return ocsp_pass(url, &[]);
        }
        return result(Status::Unsupported, text.into());
    }

    // Step 4: the candidate CRLs.
    let n = &cert.issuer;
    let dp_names = distribution_point_names(cert);
    let ca = is_ca(cert);
    let mut from_issuer = false;
    let mut unsupported = None;
    // Usable CRLs issued on or before the certificate's notAfter, and usable
    // CRLs issued after it, which may have dropped it (consulted only for
    // the revocations they still list).
    let mut usable: Vec<&Crl> = Vec::new();
    let mut issued_late: Vec<&Crl> = Vec::new();
    let mut unusable: Vec<String> = Vec::new();
    // Limits reached while judging covering CRLs (ruling T10-j): any one of
    // them means a CRL went unjudged, so no pass is possible.
    let mut limits: Vec<Limit> = Vec::new();
    let mut seen = HashSet::new();
    let mut considered = 0;
    let signer = SigningContext {
        cert,
        key: issuer_key,
        issuer: issuer_cert,
        dsa: issuer_dsa,
        label: &issuer_label,
        input,
        anchor,
        depth,
        cache,
    };
    for crl in cache.crls_from(&input.crls, n) {
        from_issuer = true;
        if !seen.insert(crl.fingerprint_sha256()) {
            continue;
        }
        let problem = match scope_of(crl, &dp_names, ca) {
            Err(UnreadableIdp) => {
                Some("its issuing distribution point extension can't be read".to_string())
            }
            Ok(Scope::DoesNotCover) => continue,
            Ok(Scope::Unsupported(reason)) => {
                unsupported.get_or_insert(reason);
                continue;
            }
            Ok(Scope::Covers) if considered == MAX_CRLS_PER_ISSUER => {
                // Fail closed: the rest can't make the result a pass.
                limits.push(Limit::CrlsPerIssuer);
                break;
            }
            Ok(Scope::Covers) => {
                considered += 1;
                match issued_after_expiry(crl, cert) {
                    Err(reason) => Some(reason),
                    Ok(late) => match usability(crl, &signer) {
                        Err(Problem::Unusable(reason)) => Some(reason),
                        Err(Problem::Unsupported(reason)) => {
                            unsupported.get_or_insert(reason);
                            None
                        }
                        Err(Problem::Capped(limit)) => {
                            if !limits.contains(&limit) {
                                limits.push(limit);
                            }
                            None
                        }
                        Ok(()) if removed_from_crl(crl, cert) => Some(
                            "it marks this certificate as removed from the CRL, which only a delta CRL may do"
                                .to_string(),
                        ),
                        Ok(()) => {
                            if late {
                                issued_late.push(crl);
                            } else {
                                usable.push(crl);
                            }
                            None
                        }
                    },
                }
            }
        };
        if let Some(p) = problem
            && !unusable.contains(&p)
        {
            unusable.push(p);
        }
    }

    // Step 5: deciding.
    let revoked = usable
        .iter()
        .chain(&issued_late)
        .filter_map(|crl| crl.find(&cert.serial))
        .filter(|e| e.revocation_date <= input.time)
        .min_by_key(|e| e.revocation_date);
    if let Some(entry) = revoked {
        return Check::revoked(format!(
            "Revoked on {} ({}).",
            time::display(entry.revocation_date),
            reason_text(entry.reason())
        ));
    }
    if let Some(url) = ocsp_good {
        return ocsp_pass(url, &limits);
    }
    if let Some(reason) = unsupported {
        return result(
            Status::Unsupported,
            format!("The CRL from {issuer_label} {reason}, which Rusty ASN.1 can't check."),
        );
    }
    if !limits.is_empty() {
        return limit_reached(&limits);
    }
    if let Some(latest) = usable.iter().max_by_key(|c| c.this_update) {
        return result(
            Status::Pass,
            format!(
                "Not revoked according to the CRL from {issuer_label} issued {}.",
                latest.this_update.format("%Y-%m-%d")
            ),
        );
    }
    if !unusable.is_empty() {
        // A fresh CRL could replace a stale or damaged one.
        return Check {
            missing_evidence: true,
            ..result(
                Status::Fail,
                format!(
                    "The CRL from {issuer_label} can't be used: {}.",
                    unusable.join("; ")
                ),
            )
        };
    }
    // A CRL fetched for the certificate could settle it, unless every CRL
    // on hand was issued after it expired.
    let missing_evidence = issued_late.is_empty();
    let missing = if !issued_late.is_empty() {
        format!(
            "every CRL from {issuer_label} was issued after this certificate expired, so it may no longer list it"
        )
    } else if from_issuer {
        format!("no CRL from {issuer_label} covers this certificate")
    } else {
        format!("no CRL from {issuer_label} was found")
    };
    let (status, mut text) = match input.revocation {
        RevocationMode::Require => (Status::Fail, format!("{}.", capitalise(&missing))),
        _ => (Status::NotChecked, format!("Not checked: {missing}.")),
    };
    if let Some(note) = ocsp_note {
        text.push_str(&format!(
            " The OCSP responder couldn't confirm it either: {note}."
        ));
    }
    Check {
        missing_evidence,
        ..result(status, text)
    }
}

fn capitalise(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

/// Whether `crl` was issued after `cert` expired without promising to keep
/// expired certificates (ExpiredCertsOnCRL dated on or before notAfter). Such
/// a CRL may have dropped the certificate, so it can't show that it wasn't
/// revoked: CAs may stop listing expired certificates, and ExpiredCertsOnCRL
/// (X.509, id-ce 60, 2.5.29.60) is how a CRL says it keeps them.
fn issued_after_expiry(crl: &Crl, cert: &Certificate) -> Result<bool, String> {
    let keeps_expired = crl
        .expired_certs_on_crl()
        .map_err(|_| "its expired certificates on CRL extension can't be read".to_string())?;
    Ok(crl.this_update > cert.not_after
        && !keeps_expired.is_some_and(|since| since <= cert.not_after))
}

/// Whether `crl` lists `cert` with reason removeFromCRL, which RFC 5280
/// §5.3.1 allows only in delta CRLs.
fn removed_from_crl(crl: &Crl, cert: &Certificate) -> bool {
    crl.find(&cert.serial)
        .is_some_and(|e| e.reason() == Some(RevocationReason::RemoveFromCrl))
}

/// What CRLs say against a good OCSP answer.
enum Overrule {
    Revoked(Check),
    /// A CRL listing the certificate couldn't be verified within a limit.
    CutShort(Limit),
    Nothing,
}

/// Ruling T12-d: a revocation of `cert` listed in a CRL from its issuer whose
/// signature verifies with the issuer's key, whatever else about that CRL
/// can't be checked (scope, delta CRLs, critical extensions, freshness). It
/// overrules a good OCSP answer. At most [`MAX_CRLS_PER_ISSUER`] CRLs that
/// list the certificate are verified, within the validation's signature
/// budget; a search cut short by either limit is [`Overrule::CutShort`].
fn verified_revocation(
    cert: &Certificate,
    issuer_key: &Spki,
    issuer_dsa: Option<&DsaParams>,
    input: &ValidationInput,
    cache: &ValidationCache,
) -> Overrule {
    let mut earliest: Option<&crate::crl::CrlEntry> = None;
    let mut cut_short = None;
    let mut checked = 0;
    let mut seen = HashSet::new();
    for crl in cache.crls_from(&input.crls, &cert.issuer) {
        let Some(entry) = crl.find(&cert.serial) else {
            continue;
        };
        if entry.revocation_date > input.time
            || entry.reason() == Some(RevocationReason::RemoveFromCrl)
            || crl.tbs_signature_alg != crl.signature_alg
            || !seen.insert(crl.fingerprint_sha256())
        {
            continue;
        }
        if checked == MAX_CRLS_PER_ISSUER {
            cut_short.get_or_insert(Limit::CrlsPerIssuer);
            break;
        }
        checked += 1;
        match cache.verify(crl, issuer_key, issuer_dsa) {
            Some(true) if earliest.is_none_or(|e| entry.revocation_date < e.revocation_date) => {
                earliest = Some(entry);
            }
            Some(_) => {}
            None => {
                cut_short.get_or_insert(Limit::SignatureChecks);
            }
        }
    }
    match (earliest, cut_short) {
        (Some(entry), _) => Overrule::Revoked(Check::revoked(format!(
            "Revoked on {} ({}).",
            time::display(entry.revocation_date),
            reason_text(entry.reason())
        ))),
        (None, Some(limit)) => Overrule::CutShort(limit),
        (None, None) => Overrule::Nothing,
    }
}

/// Step 3: a feature of `cert` that keeps its CRLs from being checked.
fn unsupported_feature(cert: &Certificate) -> Option<&'static str> {
    if cert.extension(&oids::FRESHEST_CRL).is_some() {
        return Some("This certificate points to delta CRLs, which Rusty ASN.1 can't check.");
    }
    let dps = match cert.crl_distribution_points() {
        Ok(dps) => dps.unwrap_or_default(),
        Err(_) => {
            return Some(
                "This certificate's CRL distribution points can't be read, so Rusty ASN.1 can't tell which CRLs cover it.",
            );
        }
    };
    if dps.iter().any(|dp| dp.has_crl_issuer) {
        return Some(
            "This certificate's CRLs come from another issuer (indirect CRL), which Rusty ASN.1 can't check.",
        );
    }
    if dps.iter().any(|dp| dp.has_reasons) {
        return Some("This certificate's CRLs are split by reason, which Rusty ASN.1 can't check.");
    }
    if dps.iter().any(|dp| dp.relative_name) {
        return Some(
            "This certificate names its CRL relative to the CRL issuer, which Rusty ASN.1 can't check.",
        );
    }
    None
}

type Fingerprint = [u8; 32];
/// (CRL, issuer certificate) fingerprints.
type IssuerSignedKey = (Fingerprint, Fingerprint);
/// (CRL fingerprint, issuer name, anchor fingerprint, depth). The depth is
/// part of the key: deeper searches are cut off sooner.
type SeparateSignerKey = (Fingerprint, NameKey, Fingerprint, u8);

/// Positions in a validation's CRL list, by issuer match key.
type CrlIndex = HashMap<NameKey, Vec<usize>>;

/// A work limit that cut a CRL's judgement short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limit {
    CrlsPerIssuer,
    SignatureChecks,
    SignerAttempts,
    SignersPerCrl,
    /// A separate signer would need validating deeper than
    /// `MAX_SIGNER_DEPTH`.
    SignerDepth,
    /// Building a separate signer's paths stopped at a limit.
    SignerPaths(BuildLimit),
}

impl Limit {
    fn reason(self) -> String {
        match self {
            Limit::CrlsPerIssuer => format!(
                "it checks at most {MAX_CRLS_PER_ISSUER} CRLs from one issuer, and more were offered"
            ),
            Limit::SignatureChecks => format!(
                "it stopped checking CRL signatures after {MAX_CRL_SIGNATURE_CHECKS} in this validation"
            ),
            Limit::SignerAttempts => format!(
                "it stopped trying CRL signing certificates after {MAX_SIGNER_ATTEMPTS} in this validation"
            ),
            Limit::SignersPerCrl => format!(
                "it tries at most {MAX_SIGNERS} CRL signing certificates per CRL, and more were offered"
            ),
            Limit::SignerDepth => format!(
                "it follows CRL signing certificates at most {MAX_SIGNER_DEPTH} levels deep, and this CRL needed another"
            ),
            Limit::SignerPaths(BuildLimit::Paths) => format!(
                "it builds at most {DEFAULT_MAX_PATHS} paths for a CRL signing certificate, and more were possible"
            ),
            Limit::SignerPaths(BuildLimit::Steps) => format!(
                "it stopped building paths for a CRL signing certificate after {DEFAULT_MAX_STEPS} steps"
            ),
            Limit::SignerPaths(BuildLimit::Depth) => format!(
                "it builds paths of at most {DEFAULT_MAX_DEPTH} certificates for a CRL signing certificate, and a longer one was possible"
            ),
            Limit::SignerPaths(BuildLimit::Verifications) => format!(
                "it stopped checking certificate signatures after {DEFAULT_MAX_VERIFICATIONS} while building paths for a CRL signing certificate"
            ),
        }
    }
}

/// What the search for a separate CRL signer found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignerSearch {
    /// A signer whose path validates.
    Found,
    /// No valid signer, but one whose path is Unsupported.
    PathUnsupported,
    /// No valid signer, but one whose key verifies the CRL and whose path
    /// fails only because its own revocation status (or that of a CA above
    /// it) couldn't be established: a genuine signer of unknown status.
    /// Like `PathUnsupported` it blocks a pass; it is never cached and never
    /// read as `NotFound` (ruling F-e).
    StatusUnknown,
    /// Every eligible candidate was tried and none validates.
    NotFound,
    /// The search stopped at a limit. Never cached.
    Capped(Limit),
}

/// Why a covering CRL can't be used.
enum Problem {
    Unusable(String),
    /// Completes "The CRL from {issuer} …, which Rusty ASN.1 can't check."
    Unsupported(&'static str),
    /// Judging it stopped at a limit; no pass is possible.
    Capped(Limit),
}

/// Work shared by one validation: across path building, its candidate paths
/// and the validation of separate CRL signers. CRLs are keyed by
/// fingerprint, so a CRL offered twice is checked once; certificate
/// signatures by (certificate, issuer key, DSA parameters).
#[derive(Default)]
pub(crate) struct ValidationCache {
    /// Certificate signature verifications, and their budget (ruling F-h).
    pub(crate) signatures: SignatureCache,
    /// Rule (a): whether the issuer's key verifies the CRL, per (CRL,
    /// issuer certificate) fingerprints.
    issuer_signed: RefCell<HashMap<IssuerSignedKey, bool>>,
    /// Rule (b): what the separate signer search found.
    separate_signer: RefCell<HashMap<SeparateSignerKey, SignerSearch>>,
    /// CRL signature verifications performed.
    signature_checks: Cell<usize>,
    /// Separate signer candidates tried.
    signer_attempts: Cell<usize>,
    /// CRLs dropped at the signer depth cap while a signer was on offer
    /// (see [`at_depth_cap`]).
    depth_drops: Cell<usize>,
    /// The validation's CRLs by issuer name, as (CRL count, positions by
    /// issuer match key), built on first use: one cache serves one
    /// validation, whose CRLs (shared with its CRL signers' validations)
    /// don't change (final review M11).
    crl_index: RefCell<Option<(usize, CrlIndex)>>,
    /// CRLs looked at while looking for those of an issuer, for tests.
    #[cfg(test)]
    crls_visited: Cell<usize>,
}

impl ValidationCache {
    /// The CRLs in `crls` whose issuer matches `issuer`, in their order,
    /// found through the issuer-name index rather than by scanning.
    fn crls_from<'i>(&self, crls: &'i [Arc<Crl>], issuer: &Name) -> Vec<&'i Arc<Crl>> {
        let mut index = self.crl_index.borrow_mut();
        if index.as_ref().is_none_or(|(n, _)| *n != crls.len()) {
            let mut by_issuer = CrlIndex::new();
            for (i, c) in crls.iter().enumerate() {
                by_issuer.entry(c.issuer.match_key()).or_default().push(i);
            }
            *index = Some((crls.len(), by_issuer));
        }
        let Some((_, by_issuer)) = index.as_ref() else {
            return Vec::new();
        };
        // The index only narrows the search; `matches` still decides.
        by_issuer
            .get(&issuer.match_key())
            .into_iter()
            .flatten()
            .map(|&i| &crls[i])
            .filter(|c| {
                self.visit();
                c.issuer.matches(issuer)
            })
            .collect()
    }

    /// Counts one CRL looked at (tests only).
    fn visit(&self) {
        #[cfg(test)]
        self.crls_visited.set(self.crls_visited.get() + 1);
    }

    /// CRLs looked at so far while looking for those of an issuer.
    #[cfg(test)]
    pub(crate) fn crls_visited(&self) -> usize {
        self.crls_visited.get()
    }

    /// A cache whose certificate signature budget is `budget`.
    #[cfg(test)]
    pub(crate) fn with_signature_budget(budget: usize) -> Self {
        ValidationCache {
            signatures: SignatureCache::with_budget(budget),
            ..Default::default()
        }
    }

    /// CRL signature verifications performed so far.
    #[cfg(test)]
    pub(crate) fn signature_checks(&self) -> usize {
        self.signature_checks.get()
    }

    /// Separate signer candidates tried so far.
    #[cfg(test)]
    pub(crate) fn signer_attempts(&self) -> usize {
        self.signer_attempts.get()
    }

    /// Verifies `crl` with `key`, or `None` once the budget is spent.
    fn verify(&self, crl: &Crl, key: &Spki, dsa: Option<&DsaParams>) -> Option<bool> {
        let done = self.signature_checks.get();
        if done == MAX_CRL_SIGNATURE_CHECKS {
            return None;
        }
        self.signature_checks.set(done + 1);
        // A signature BIT STRING with unused bits is malformed and never verifies.
        Some(
            crl.signature_unused_bits == 0
                && sig::verify(&crl.signature_alg, crl.tbs(), &crl.signature, key, dsa)
                    == SigOutcome::Valid,
        )
    }
}

/// What decides who may have signed the CRLs for `cert`.
struct SigningContext<'a> {
    cert: &'a Certificate,
    key: &'a Spki,
    issuer: Option<&'a Arc<Certificate>>,
    dsa: Option<&'a DsaParams>,
    label: &'a str,
    input: &'a ValidationInput<'a>,
    anchor: Option<&'a Arc<Certificate>>,
    depth: u8,
    cache: &'a ValidationCache,
}

/// Whether a CRL that covers the certificate can be used, and if not, why.
fn usability(crl: &Crl, signer: &SigningContext) -> Result<(), Problem> {
    crl_checks(crl, signer).map_err(Problem::Unusable)?;
    if issuer_signed(crl, signer)? {
        return Ok(());
    }
    // (b) A separate CRL signing certificate, under the same anchor.
    match separate_signer(crl, signer) {
        SignerSearch::Found => Ok(()),
        SignerSearch::Capped(limit) => Err(Problem::Capped(limit)),
        SignerSearch::PathUnsupported => Err(Problem::Unsupported(SIGNER_PATH_UNSUPPORTED)),
        SignerSearch::StatusUnknown => Err(Problem::Unsupported(SIGNER_STATUS_UNKNOWN)),
        // Either no key verified it, or every signer whose key did is itself
        // invalid (expired, revoked, badly signed, …).
        SignerSearch::NotFound => Err(Problem::Unusable(format!(
            "it isn't signed by {} or by a valid CRL signing certificate that chains to the same trust anchor",
            signer.label
        ))),
    }
}

/// Whether a CRL's extension is critical and not understood, so the CRL can't be used.
fn blocks_crl(e: &Extension) -> bool {
    e.critical && !UNDERSTOOD_CRL_EXTENSIONS.contains(&e.oid)
}

/// Why the critical flag of a CRL's extension is a problem, as a display-ready
/// sentence; `None` when it isn't one.
pub fn critical_problem(e: &Extension) -> Option<&'static str> {
    blocks_crl(e).then_some(
        "Rusty ASN.1 doesn't understand this critical extension, so it doesn't use this CRL to check revocation.",
    )
}

/// The CRL's own checks, before any signature.
fn crl_checks(crl: &Crl, signer: &SigningContext) -> Result<(), String> {
    if let Some(e) = crl.extensions.iter().find(|e| blocks_crl(e)) {
        let name = ext_name(&e.oid).map_or_else(|| e.oid.to_string(), str::to_string);
        return Err(format!(
            "it has a critical {name} extension Rusty ASN.1 doesn't understand"
        ));
    }
    if crl.has_unknown_critical_entry_extension() {
        return Err("an entry has a critical extension Rusty ASN.1 doesn't understand".into());
    }
    // Freshness. A CRL without nextUpdate could be replayed for ever, so
    // Require refuses it (ruling T10-b'); BestEffort still uses it. A CRL
    // issued after the validation time is still used: it lists every
    // revocation up to its issue, and entries dated after the validation time
    // don't count.
    match crl.next_update {
        Some(next) if signer.input.time > next => {
            return Err(format!("it expired on {}", time::display(next)));
        }
        None if signer.input.revocation == RevocationMode::Require => {
            return Err(
                "it has no next update date, so Rusty ASN.1 can't tell whether it's current".into(),
            );
        }
        _ => {}
    }
    if crl.tbs_signature_alg != crl.signature_alg {
        return Err("its signature algorithm fields don't match".into());
    }
    Ok(())
}

/// Rule (a): `Ok(true)` when the certificate's issuer signed the CRL with its
/// own key, `Ok(false)` to try rule (b).
fn issuer_signed(crl: &Crl, signer: &SigningContext) -> Result<bool, Problem> {
    let Some(issuer) = signer.issuer else {
        return Ok(false);
    };
    // DSA parameters inherited from above the issuer depend on the path, so
    // such a verification isn't cached.
    let key = (crl.fingerprint_sha256(), issuer.fingerprint_sha256());
    let cacheable = signer.dsa.is_none();
    let cached = if cacheable {
        signer.cache.issuer_signed.borrow().get(&key).copied()
    } else {
        None
    };
    let verified = match cached {
        Some(v) => v,
        None => {
            let v = signer
                .cache
                .verify(crl, signer.key, signer.dsa)
                .ok_or(Problem::Capped(Limit::SignatureChecks))?;
            if cacheable {
                signer.cache.issuer_signed.borrow_mut().insert(key, v);
            }
            v
        }
    };
    if !verified {
        return Ok(false);
    }
    if allows_crl_signing(issuer) {
        return Ok(true);
    }
    Err(Problem::Unusable(format!(
        "{} isn't allowed to sign CRLs",
        signer.label
    )))
}

/// Rule (b): a certificate named like the CRL's issuer, allowed to sign CRLs,
/// whose key verifies the CRL and which itself validates to the same anchor.
/// Only tried below `MAX_SIGNER_DEPTH` (see [`at_depth_cap`]).
/// Candidates whose subject key identifier is the CRL's authority key
/// identifier go first (a hint only: SKIs can be copied, so a truncated
/// search is `Capped`, never `NotFound`). A signer's path build that stops at
/// a limit is `Capped` too, unless some signer validates.
fn separate_signer(crl: &Crl, s: &SigningContext) -> SignerSearch {
    let Some(anchor) = s.anchor else {
        return SignerSearch::NotFound;
    };
    if s.depth >= MAX_SIGNER_DEPTH {
        // Depends on the certificate, not just its issuer: never cached.
        return at_depth_cap(crl, s);
    }
    let key = (
        crl.fingerprint_sha256(),
        s.cert.issuer.match_key(),
        anchor.fingerprint_sha256(),
        s.depth,
    );
    if let Some(&v) = s.cache.separate_signer.borrow().get(&key) {
        return v;
    }
    let found = find_separate_signer(crl, s, anchor);
    // A search cut short says nothing about the candidates it skipped, and a
    // signer of unknown status is never remembered (ruling F-e).
    if !matches!(found, SignerSearch::Capped(_) | SignerSearch::StatusUnknown) {
        s.cache.separate_signer.borrow_mut().insert(key, found);
    }
    found
}

/// Rule (b) at `MAX_SIGNER_DEPTH`, where no signer can be followed. A CRL
/// that doesn't list the certificate can only add a pass, so dropping it
/// hides no revocation and it is simply not usable (the self-issued key
/// rollovers of PKITS 4.5.3 to 4.5.7 reach this). One that lists it, with
/// a signer on offer, is a limit (ruling T10-k).
///
/// That reasoning holds only for the certificate being checked. At the cap
/// it is always a separate signer's (or its CA's) certificate, and a pass
/// lost there can fail that signer's path, which would drop a revoking CRL
/// further up. So each such drop is counted, and a signer search whose
/// nested path fails after one is cut short (ruling T10-m).
fn at_depth_cap(crl: &Crl, s: &SigningContext) -> SignerSearch {
    if signer_candidates(crl, s).is_empty() {
        return SignerSearch::NotFound;
    }
    if crl.find(&s.cert.serial).is_some() {
        return SignerSearch::Capped(Limit::SignerDepth);
    }
    s.cache.depth_drops.set(s.cache.depth_drops.get() + 1);
    SignerSearch::NotFound
}

/// The certificates rule (b) may try for `crl`, other than the issuer, AKI
/// matches first.
fn signer_candidates(crl: &Crl, s: &SigningContext) -> Vec<Arc<Certificate>> {
    let mut seen = HashSet::new();
    if let Some(issuer) = s.issuer {
        // Its key has already been tried.
        seen.insert(issuer.fingerprint_sha256());
    }
    let mut candidates: Vec<Arc<Certificate>> = s
        .input
        .sources
        .iter()
        .flat_map(|source| source.issuers_of(s.cert))
        .filter(|c| seen.insert(c.fingerprint_sha256()) && allows_crl_signing(c))
        .collect();
    if let Some(aki) = crl.authority_key_id() {
        // Stable: otherwise in source order.
        candidates.sort_by_key(|c| c.subject_key_id().as_deref() != Some(aki.as_slice()));
    }
    candidates
}

/// Whether a signer's path failed only on revocation checks that found no
/// revocation: its status couldn't be established. Outside input (a forged
/// CRL, an incomplete CRL set) can cause that, so it must never make a
/// genuine signer count as "not found" (ruling F-e). Anything else that
/// fails, an actual revocation included, can't be induced by adding inputs.
fn fails_only_for_unknown_status(result: &ValidationResult) -> bool {
    let mut fails = result
        .certs
        .iter()
        .flat_map(|r| &r.checks)
        .filter(|c| c.status == Status::Fail)
        .peekable();
    fails.peek().is_some() && fails.all(|c| c.kind == CheckKind::Revocation && !c.revoked)
}

/// Invariant: adding certificates or CRLs can turn a pass into a failure or
/// "can't be checked", never a failure into a pass. So a candidate whose key
/// verifies the CRL is `NotFound` only when its path fails for a reason no
/// added input can cause.
fn find_separate_signer(crl: &Crl, s: &SigningContext, anchor: &Arc<Certificate>) -> SignerSearch {
    let input = s.input;
    let mut unsupported = false;
    // A genuine signer whose own revocation status is unknown.
    let mut status_unknown = false;
    let candidates = signer_candidates(crl, s);
    let truncated = candidates.len() > MAX_SIGNERS;
    // The first limit a signer's path build hit.
    let mut paths_cut = None;
    // Whether a signer path failed after a CRL was dropped at the depth cap.
    let mut depth_cut = false;
    let anchors = TrustAnchors::new(input.anchors.label(), vec![anchor.clone()]);
    for candidate in candidates.into_iter().take(MAX_SIGNERS) {
        let attempts = s.cache.signer_attempts.get();
        if attempts == MAX_SIGNER_ATTEMPTS {
            return SignerSearch::Capped(Limit::SignerAttempts);
        }
        s.cache.signer_attempts.set(attempts + 1);
        match s.cache.verify(crl, &candidate.spki, None) {
            None => return SignerSearch::Capped(Limit::SignatureChecks),
            Some(false) => continue,
            Some(true) => {}
        }
        let signer_input = ValidationInput {
            target: candidate.clone(),
            anchors: &anchors,
            sources: input.sources.clone(),
            crls: input.crls.clone(),
            ocsp: input.ocsp.clone(),
            time: input.time,
            purpose: Purpose::Any,
            hostname: None,
            revocation: input.revocation,
            policy: PolicyInput::default(),
        };
        let built = build_paths_with(
            &candidate,
            &anchors,
            &input.sources,
            input.time,
            &BuildOptions::default(),
            &s.cache.signatures,
        );
        for path in built.paths.iter().filter(|p| p.anchor.is_some()) {
            let drops = s.cache.depth_drops.get();
            let result = validate_path_at(path, &signer_input, s.depth + 1, s.cache);
            if result.verdict != Verdict::Valid && s.cache.depth_drops.get() != drops {
                // A CRL dropped at the depth cap may be why it failed.
                depth_cut = true;
            }
            match result.verdict {
                Verdict::Valid => return SignerSearch::Found,
                Verdict::Unsupported => unsupported = true,
                Verdict::Invalid if fails_only_for_unknown_status(&result) => {
                    status_unknown = true;
                }
                Verdict::Invalid => {}
            }
        }
        // Paths not built may validate: keep trying the other candidates,
        // but never conclude "not found".
        paths_cut = paths_cut.or(built.truncated);
    }
    if truncated {
        return SignerSearch::Capped(Limit::SignersPerCrl);
    }
    if depth_cut {
        return SignerSearch::Capped(Limit::SignerDepth);
    }
    if let Some(limit) = paths_cut {
        return SignerSearch::Capped(Limit::SignerPaths(limit));
    }
    if status_unknown {
        SignerSearch::StatusUnknown
    } else if unsupported {
        SignerSearch::PathUnsupported
    } else {
        SignerSearch::NotFound
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::AlgorithmId;
    use crate::crl::Crl;
    use crate::ocsp::OcspStatus;
    use crate::oids;
    use crate::store::{CertPool, TrustAnchors};
    use crate::test_util::{fixture, sample};
    use crate::validate::{
        CertBadge, OcspEvidence, PolicyInput, Purpose, ValidationResult, Verdict, validate,
    };
    use chrono::{DateTime, Utc};
    use const_oid::ObjectIdentifier;

    fn cert(name: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(name)).unwrap())
    }

    fn crl(name: &str) -> Crl {
        Crl::from_der(&fixture(name)).unwrap()
    }

    fn t(day: &str) -> DateTime<Utc> {
        format!("{day}T00:00:00Z").parse().unwrap()
    }

    /// Validates `target` for any purpose under the root anchor, with `pool`
    /// as intermediates.
    fn run_with(
        target: Arc<Certificate>,
        pool: Vec<Arc<Certificate>>,
        crls: Vec<Crl>,
        ocsp: Vec<OcspEvidence>,
        mode: RevocationMode,
        time: &str,
    ) -> ValidationResult {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", pool);
        let input = ValidationInput {
            target,
            anchors: &anchors,
            sources: vec![&pool],
            crls: crls.into_iter().map(Arc::new).collect(),
            ocsp,
            time: t(time),
            purpose: Purpose::Any,
            hostname: None,
            revocation: mode,
            policy: PolicyInput::default(),
        };
        validate(&input)
    }

    /// Anchors [root], pool [int], CRLs parsed from fixtures.
    fn rev(target: &str, crls: &[&str], mode: RevocationMode, time: &str) -> ValidationResult {
        run_with(
            cert(target),
            vec![cert("int.pem")],
            crls.iter().map(|f| crl(f)).collect(),
            Vec::new(),
            mode,
            time,
        )
    }

    fn find(r: &ValidationResult, i: usize, kind: CheckKind) -> &Check {
        r.certs[i]
            .checks
            .iter()
            .find(|c| c.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} check on {i}: {:#?}", r.certs[i].checks))
    }

    fn expl(r: &ValidationResult, i: usize, kind: CheckKind) -> &str {
        &find(r, i, kind).explanation
    }

    fn status(r: &ValidationResult, i: usize, kind: CheckKind) -> Status {
        find(r, i, kind).status
    }

    // ----- DER helpers for tests -----

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match c.len() {
            n if n < 0x80 => v.push(n as u8),
            n if n < 0x100 => v.extend([0x81, n as u8]),
            n if n < 0x10000 => v.extend([0x82, (n >> 8) as u8, n as u8]),
            n => v.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
        }
        v.extend_from_slice(c);
        v
    }

    fn ext_der(e: &Extension) -> Vec<u8> {
        let mut body = tlv(0x06, e.oid.as_bytes());
        if e.critical {
            body.extend([0x01, 0x01, 0xff]);
        }
        body.extend(tlv(0x04, &e.value));
        tlv(0x30, &body)
    }

    fn extension(oid: ObjectIdentifier, critical: bool, value: &[u8]) -> Extension {
        Extension {
            oid,
            critical,
            value: value.to_vec(),
            range: 0..0,
        }
    }

    fn utc(at: DateTime<Utc>) -> Vec<u8> {
        tlv(0x17, at.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    }

    fn alg_der(a: &AlgorithmId) -> Vec<u8> {
        let mut body = tlv(0x06, a.oid.as_bytes());
        body.extend(a.params.clone().unwrap_or_default());
        tlv(0x30, &body)
    }

    /// Encodes `crl`'s fields again and parses the result. The signature no
    /// longer matches, so only checks made before the signature can pass.
    fn reencode(crl: &Crl) -> Crl {
        let mut tbs = vec![0x02, 0x01, 0x01];
        tbs.extend(alg_der(&crl.tbs_signature_alg));
        tbs.extend(&crl.issuer.der);
        tbs.extend(utc(crl.this_update));
        if let Some(n) = crl.next_update {
            tbs.extend(utc(n));
        }
        if !crl.entries.is_empty() {
            let mut list = Vec::new();
            for e in &crl.entries {
                let mut entry = tlv(0x02, &e.serial);
                entry.extend(utc(e.revocation_date));
                if !e.extensions.is_empty() {
                    let exts: Vec<u8> = e.extensions.iter().flat_map(ext_der).collect();
                    entry.extend(tlv(0x30, &exts));
                }
                list.extend(tlv(0x30, &entry));
            }
            tbs.extend(tlv(0x30, &list));
        }
        if !crl.extensions.is_empty() {
            let exts: Vec<u8> = crl.extensions.iter().flat_map(ext_der).collect();
            tbs.extend(tlv(0xa0, &tlv(0x30, &exts)));
        }
        let mut outer = tlv(0x30, &tbs);
        outer.extend(alg_der(&crl.signature_alg));
        let mut bits = vec![0];
        bits.extend(&crl.signature);
        outer.extend(tlv(0x03, &bits));
        Crl::from_der(&tlv(0x30, &outer)).unwrap()
    }

    /// `crl` with the extension `oid` replaced (or added).
    fn with_crl_ext(mut crl: Crl, oid: ObjectIdentifier, critical: bool, value: &[u8]) -> Crl {
        crl.extensions.retain(|e| e.oid != oid);
        crl.extensions.push(extension(oid, critical, value));
        crl
    }

    /// `c` with the extension `oid` replaced (or added). The signature covers
    /// the original bytes, so it still verifies.
    fn with_cert_ext(
        c: &Certificate,
        oid: ObjectIdentifier,
        critical: bool,
        value: &[u8],
    ) -> Arc<Certificate> {
        let mut c = c.clone();
        c.extensions.retain(|e| e.oid != oid);
        c.extensions.push(extension(oid, critical, value));
        Arc::new(c)
    }

    fn uri(u: &str) -> Vec<u8> {
        tlv(0x86, u.as_bytes())
    }

    /// A DistributionPointName with a fullName of `names` (encoded GeneralNames).
    fn full_name(names: &[u8]) -> Vec<u8> {
        tlv(0xa0, &tlv(0xa0, names))
    }

    fn relative_name() -> Vec<u8> {
        let atv = tlv(
            0x30,
            &[&tlv(0x06, &[0x55, 0x04, 0x03])[..], &tlv(0x0c, b"x")].concat(),
        );
        tlv(0xa0, &tlv(0xa1, &atv))
    }

    fn idp(body: &[u8]) -> Vec<u8> {
        tlv(0x30, body)
    }

    fn crldp(points: &[Vec<u8>]) -> Vec<u8> {
        let dps: Vec<u8> = points.iter().flat_map(|p| tlv(0x30, p)).collect();
        tlv(0x30, &dps)
    }

    const INT_URL: &str = "http://crl.example.test/int.crl";
    const UNUSABLE_SIG: &str = "The CRL from Rusty Test Issuing CA can't be used: it isn't signed by Rusty Test Issuing CA or by a valid CRL signing certificate that chains to the same trust anchor.";

    // ----- the brief's tests -----

    #[test]
    fn revoked_leaf_fails_with_reason() {
        let r = rev(
            "leaf-revoked.pem",
            &["int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
        assert_eq!(
            rev(
                "leaf-revoked.pem",
                &["int.crl", "root.crl"],
                RevocationMode::Require,
                "2025-05-01"
            )
            .certs[0]
                .badge(),
            CertBadge::Valid
        );
    }

    #[test]
    fn good_leaf_passes_and_modes() {
        let r = rev(
            "leaf.pem",
            &["int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01."
        );
        let none = rev("leaf.pem", &[], RevocationMode::BestEffort, "2026-06-01");
        assert_eq!(none.verdict, Verdict::Valid);
        assert_eq!(status(&none, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(
            rev("leaf.pem", &[], RevocationMode::Require, "2026-06-01").verdict,
            Verdict::Invalid
        );
    }

    #[test]
    fn stale_crl_is_unusable() {
        let stale = rev(
            "leaf.pem",
            &["int-stale.crl", "root.crl"],
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(
            expl(&stale, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: it expired on 2026-01-01 00:00:00 UTC."
        );
    }

    #[test]
    fn idp_matching_uri_covers_the_cert() {
        assert_eq!(
            crl_scope(&crl("int-idp.crl"), &cert("leaf.pem")),
            Scope::Covers
        );
        let ok = rev(
            "leaf.pem",
            &["int-idp.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(ok.verdict, Verdict::Valid);
        let revoked = rev(
            "leaf-revoked.pem",
            &["int-idp.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(
            expl(&revoked, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
        // root.crl has no IDP, so it covers the intermediate whatever the intermediate's CRLDP says
        assert_eq!(status(&ok, 1, CheckKind::Revocation), Status::Pass);
    }

    #[test]
    fn idp_with_other_uri_does_not_cover() {
        assert_eq!(
            crl_scope(&crl("int-idp-other.crl"), &cert("leaf.pem")),
            Scope::DoesNotCover
        );
        let be = rev(
            "leaf.pem",
            &["int-idp-other.crl", "root.crl"],
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(status(&be, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(
            expl(&be, 0, CheckKind::Revocation),
            "Not checked: no CRL from Rusty Test Issuing CA covers this certificate."
        );
        let req = rev(
            "leaf.pem",
            &["int-idp-other.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(req.verdict, Verdict::Invalid);
        assert_eq!(
            expl(&req, 0, CheckKind::Revocation),
            "No CRL from Rusty Test Issuing CA covers this certificate."
        );
    }

    #[test]
    fn only_ca_certs_crl_excludes_leaf() {
        assert_eq!(
            crl_scope(&crl("int-idp-ca-only.crl"), &cert("leaf.pem")),
            Scope::DoesNotCover
        );
        assert_eq!(
            crl_scope(&crl("int-idp-ca-only.crl"), &cert("int2.pem")),
            Scope::Covers
        );
        assert_eq!(
            rev(
                "leaf.pem",
                &["int-idp-ca-only.crl", "root.crl"],
                RevocationMode::Require,
                "2026-06-01"
            )
            .verdict,
            Verdict::Invalid
        );
    }

    #[test]
    fn only_some_reasons_is_unsupported() {
        assert_eq!(
            crl_scope(&crl("int-idp-reasons.crl"), &cert("leaf.pem")),
            Scope::Unsupported("covers only some revocation reasons")
        );
        let r = rev(
            "leaf.pem",
            &["int-idp-reasons.crl", "root.crl"],
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA covers only some revocation reasons, which Rusty ASN.1 can't check."
        );
    }

    #[test]
    fn digicert_crl_scope_is_supported() {
        // No DigiCert certificate is bundled, so test the IDP half directly.
        let idp = Crl::from_der(&sample("X509_CRL.crl"))
            .unwrap()
            .issuing_distribution_point()
            .unwrap()
            .unwrap();
        let url = "http://crl3.digicert.com/DigiCertG5TLSRSA4096SHA3842021CA1-1.crl";
        assert_eq!(
            idp_scope(&idp, &[GeneralName::Uri(url.into())], false),
            Scope::Covers
        );
        assert_eq!(
            idp_scope(&idp, &[GeneralName::Uri(url.to_uppercase())], false),
            Scope::DoesNotCover
        );
    }

    #[test]
    fn crl_index_lookup_is_fast() {
        let crl = Crl::from_der(&sample("X509_CRL.crl")).unwrap();
        let start = std::time::Instant::now();
        for i in 0u32..10_000 {
            let _ = crl.find(&i.to_be_bytes());
        }
        for e in crl.entries.iter().take(1000) {
            assert!(crl.find(&e.serial).is_some());
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    // ----- policy modes -----

    #[test]
    fn off_and_missing_crls_per_mode() {
        let off = rev(
            "leaf-revoked.pem",
            &["int.crl", "root.crl"],
            RevocationMode::Off,
            "2026-06-01",
        );
        assert_eq!(off.verdict, Verdict::Valid);
        assert_eq!(
            expl(&off, 0, CheckKind::Revocation),
            "Revocation checking is off."
        );

        let req = rev("leaf.pem", &[], RevocationMode::Require, "2026-06-01");
        assert_eq!(status(&req, 0, CheckKind::Revocation), Status::Fail);
        assert_eq!(
            expl(&req, 0, CheckKind::Revocation),
            "No CRL from Rusty Test Issuing CA was found."
        );
        assert_eq!(
            expl(&req, 1, CheckKind::Revocation),
            "No CRL from Rusty Test Root CA was found."
        );
        // Missing evidence is a failure, not a revocation.
        assert_eq!(req.certs[0].badge(), CertBadge::Invalid);

        let be = rev("leaf.pem", &[], RevocationMode::BestEffort, "2026-06-01");
        assert_eq!(
            expl(&be, 0, CheckKind::Revocation),
            "Not checked: no CRL from Rusty Test Issuing CA was found."
        );
        assert_eq!(
            be.body(),
            "All 3 certificates passed every check. Revocation wasn't checked for 2 of them."
        );
    }

    #[test]
    fn stale_crl_under_require_is_never_valid() {
        let r = rev(
            "leaf.pem",
            &["int-stale.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        assert_eq!(r.certs[0].badge(), CertBadge::Invalid);
        // Before nextUpdate the same CRL is usable.
        let fresh = rev(
            "leaf.pem",
            &["int-stale.crl", "root.crl"],
            RevocationMode::Require,
            "2025-12-31",
        );
        assert_eq!(fresh.verdict, Verdict::Valid);
    }

    #[test]
    fn a_usable_crl_wins_over_an_unusable_one() {
        let r = rev(
            "leaf.pem",
            &["int-stale.crl", "int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(r.verdict, Verdict::Valid);
        let r = rev(
            "leaf-revoked.pem",
            &["int-idp-other.crl", "int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
    }

    #[test]
    fn revocation_beats_unsupported_and_unsupported_beats_pass() {
        // A usable CRL listing the serial decides, whatever else is offered.
        let r = rev(
            "leaf-revoked.pem",
            &["int-idp-reasons.crl", "int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        // An unsupported candidate makes an otherwise clean result Unsupported.
        let r = rev(
            "leaf.pem",
            &["int-idp-reasons.crl", "int.crl", "root.crl"],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(r.verdict, Verdict::Unsupported);
    }

    #[test]
    fn anchor_target_is_not_checked_for_revocation() {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", Vec::new());
        let input = ValidationInput {
            target: cert("root.pem"),
            anchors: &anchors,
            sources: vec![&pool],
            crls: Vec::new(),
            ocsp: Vec::new(),
            time: t("2026-06-01"),
            purpose: Purpose::Any,
            hostname: None,
            revocation: RevocationMode::Require,
            policy: PolicyInput::default(),
        };
        let r = validate(&input);
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Trust anchors aren't checked for revocation."
        );
        assert_eq!(
            r.body(),
            "The certificate passed every check. Revocation wasn't checked for it."
        );
    }

    // ----- OCSP evidence -----

    /// OCSP evidence for `c`, checked against the Issuing CA's key.
    /// An answer about `c` from int, current from 2025 to 2045.
    fn ocsp_for(c: &Certificate, url: &str, outcome: Result<OcspStatus, String>) -> OcspEvidence {
        let answered = outcome.is_ok();
        OcspEvidence {
            url: url.to_string(),
            cert_sha256: c.fingerprint_sha256(),
            issuer_spki_sha256: cert("int.pem").spki.sha256(),
            outcome,
            this_update: answered.then(|| t("2025-01-01")),
            next_update: answered.then(|| t("2045-01-01")),
        }
    }

    #[test]
    fn ocsp_for_another_issuer_is_ignored() {
        // The right certificate, but checked against another key (S16).
        let leaf = cert("leaf.pem");
        let mut evidence = ocsp_for(&leaf, "http://ocsp.example.test", Ok(OcspStatus::Good));
        evidence.issuer_spki_sha256 = cert("root.pem").spki.sha256();
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            vec![evidence],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "No CRL from Rusty Test Issuing CA was found."
        );
    }

    #[test]
    fn crl_revocation_beats_ocsp_good() {
        let r = run_ocsp(
            "leaf-revoked.pem",
            &["int.crl", "root.crl"],
            Ok(OcspStatus::Good),
            RevocationMode::BestEffort,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        assert!(
            find(&r, 0, CheckKind::Revocation).revoked,
            "{}",
            expl(&r, 0, CheckKind::Revocation)
        );
        // An OCSP revocation beats another responder's good answer.
        let leaf = cert("leaf.pem");
        let revoked = OcspStatus::Revoked {
            time: t("2025-07-01"),
            reason: None,
        };
        let evidence = vec![
            ocsp_for(&leaf, "http://a.example.test", Ok(OcspStatus::Good)),
            ocsp_for(&leaf, "http://b.example.test", Ok(revoked)),
        ];
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            evidence,
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
    }

    fn run_ocsp(
        target: &str,
        crls: &[&str],
        ocsp: Result<OcspStatus, String>,
        mode: RevocationMode,
    ) -> ValidationResult {
        let target = cert(target);
        let evidence = vec![ocsp_for(&target, "http://ocsp.example.test", ocsp)];
        run_with(
            target,
            vec![cert("int.pem")],
            crls.iter().map(|f| crl(f)).collect(),
            evidence,
            mode,
            "2026-06-01",
        )
    }

    #[test]
    fn ocsp_answers_come_first() {
        let good = run_ocsp(
            "leaf.pem",
            &["root.crl"],
            Ok(OcspStatus::Good),
            RevocationMode::Require,
        );
        assert_eq!(status(&good, 0, CheckKind::Revocation), Status::Pass);
        assert_eq!(
            expl(&good, 0, CheckKind::Revocation),
            "Not revoked according to the OCSP responder at http://ocsp.example.test."
        );
        assert_eq!(good.verdict, Verdict::Valid);

        let revoked = OcspStatus::Revoked {
            time: t("2025-07-01"),
            reason: Some(crate::crl::RevocationReason::Superseded),
        };
        let r = run_ocsp(
            "leaf.pem",
            &["int.crl", "root.crl"],
            Ok(revoked),
            RevocationMode::BestEffort,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-07-01 00:00:00 UTC (superseded), according to the OCSP responder at http://ocsp.example.test."
        );

        // Good OCSP skips the unsupported-feature checks on the certificate.
        let leaf = cert("leaf.pem");
        let delta = with_cert_ext(
            &leaf,
            oids::FRESHEST_CRL,
            false,
            &crldp(&[full_name(&uri(INT_URL))]),
        );
        let evidence = vec![ocsp_for(
            &delta,
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        )];
        let r = run_with(
            delta,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            evidence,
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Pass);

        // Ruling T12-d: a revocation listed in a CRL whose signature verifies
        // beats a good OCSP answer, even though the certificate's delta CRLs
        // make that CRL otherwise unsupported.
        let revoked_delta = with_cert_ext(
            &cert("leaf-revoked.pem"),
            oids::FRESHEST_CRL,
            false,
            &crldp(&[full_name(&uri(INT_URL))]),
        );
        let evidence = vec![ocsp_for(
            &revoked_delta,
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        )];
        let r = run_with(
            revoked_delta,
            vec![cert("int.pem")],
            vec![crl("int.crl"), crl("root.crl")],
            evidence,
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
        // A CRL that can't be checked (split by reason) and doesn't list the
        // certificate leaves the good answer standing.
        let r = run_ocsp(
            "leaf-revoked.pem",
            &["int-idp-reasons.crl", "root.crl"],
            Ok(OcspStatus::Good),
            RevocationMode::BestEffort,
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Pass);
    }

    #[test]
    fn crl_with_a_bad_signature_doesnt_overrule_ocsp_good() {
        let revoked_delta = with_cert_ext(
            &cert("leaf-revoked.pem"),
            oids::FRESHEST_CRL,
            false,
            &crldp(&[full_name(&uri(INT_URL))]),
        );
        let evidence = vec![ocsp_for(
            &revoked_delta,
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        )];
        let mut forged = crl("int.crl");
        let last = forged.signature.len() - 1;
        forged.signature[last] ^= 1;
        let r = run_with(
            revoked_delta,
            vec![cert("int.pem")],
            vec![forged, crl("root.crl")],
            evidence,
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Pass);
    }

    #[test]
    fn ocsp_error_texts_are_not_escaped_twice() {
        let leaf = cert("leaf.pem");
        let evidence = vec![ocsp_for(
            &leaf,
            "http://ocsp.example.test",
            Err("https://x.test/\\0A can't be fetched\nnow.".into()),
        )];
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            evidence,
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not checked: no CRL from Rusty Test Issuing CA was found. The OCSP responder couldn't confirm it either: https://x.test/\\0A can't be fetched\\0Anow."
        );
    }

    #[test]
    fn unknown_or_failed_ocsp_falls_back_to_crls() {
        let r = run_ocsp(
            "leaf-revoked.pem",
            &["int.crl", "root.crl"],
            Ok(OcspStatus::Unknown),
            RevocationMode::Require,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);

        let r = run_ocsp(
            "leaf.pem",
            &["root.crl"],
            Ok(OcspStatus::Unknown),
            RevocationMode::BestEffort,
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not checked: no CRL from Rusty Test Issuing CA was found. The OCSP responder couldn't confirm it either: it doesn't know this certificate."
        );

        let r = run_ocsp(
            "leaf.pem",
            &["root.crl"],
            Err("The server didn't answer in 15 seconds.".into()),
            RevocationMode::Require,
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "No CRL from Rusty Test Issuing CA was found. The OCSP responder couldn't confirm it either: The server didn't answer in 15 seconds."
        );
    }

    #[test]
    fn ocsp_for_another_certificate_is_ignored() {
        let leaf = cert("leaf.pem");
        let other = ocsp_for(
            &cert("leaf2.pem"),
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        );
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            vec![other],
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
    }

    #[test]
    fn explanations_escape_urls_and_names() {
        let leaf = cert("leaf.pem");
        let evidence = vec![ocsp_for(
            &leaf,
            "http://evil.test/\nPASS",
            Ok(OcspStatus::Good),
        )];
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("root.crl")],
            evidence,
            RevocationMode::Require,
            "2026-06-01",
        );
        let e = expl(&r, 0, CheckKind::Revocation);
        assert_eq!(
            e,
            "Not revoked according to the OCSP responder at http://evil.test/\\0APASS."
        );

        // A CRL issuer name with a control character, shown escaped.
        let evil = crate::name::Name::from_der(&crate::name::encode_for_test(&[&[(
            "2.5.4.3", 0x0c, "Evil\nCA",
        )]]))
        .unwrap();
        let mut leaf = (*cert("leaf.pem")).clone();
        leaf.issuer = evil.clone();
        let mut reasons = crl("int-idp-reasons.crl");
        reasons.issuer = evil;
        let int = cert("int.pem");
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", vec![int.clone()]);
        let input = input_for(&anchors, &pool, vec![reasons], RevocationMode::Require);
        let run = |issuer| {
            check(
                &leaf,
                &int.spki,
                issuer,
                None,
                &input,
                Some(&cert("root.pem")),
                0,
                &ValidationCache::default(),
            )
        };
        // Named like every other revocation sentence (final review M12):
        // by the issuer certificate's name, or else the escaped issuer DN.
        let c = run(Some(&int));
        assert_eq!(c.status, Status::Unsupported);
        assert_eq!(
            c.explanation,
            "The CRL from Rusty Test Issuing CA covers only some revocation reasons, which Rusty ASN.1 can't check."
        );
        assert_eq!(
            run(None).explanation,
            "The CRL from CN=Evil\\0ACA covers only some revocation reasons, which Rusty ASN.1 can't check."
        );
    }

    fn input_for<'a>(
        anchors: &'a TrustAnchors,
        pool: &'a CertPool,
        crls: Vec<Crl>,
        mode: RevocationMode,
    ) -> ValidationInput<'a> {
        ValidationInput {
            target: cert("leaf.pem"),
            anchors,
            sources: vec![pool],
            crls: crls.into_iter().map(Arc::new).collect(),
            ocsp: Vec::new(),
            time: t("2026-06-01"),
            purpose: Purpose::Any,
            hostname: None,
            revocation: mode,
            policy: PolicyInput::default(),
        }
    }

    // ----- unsupported features of the certificate -----

    fn leaf_check_with(ext: ObjectIdentifier, value: &[u8]) -> Check {
        let leaf = with_cert_ext(&cert("leaf.pem"), ext, false, value);
        let r = run_with(
            leaf,
            vec![cert("int.pem")],
            vec![crl("int.crl"), crl("root.crl")],
            Vec::new(),
            RevocationMode::BestEffort,
            "2026-06-01",
        );
        assert_eq!(r.verdict, Verdict::Unsupported, "{:#?}", r.certs[0].checks);
        find(&r, 0, CheckKind::Revocation).clone()
    }

    #[test]
    fn certificate_features_that_cant_be_checked() {
        let delta = leaf_check_with(oids::FRESHEST_CRL, &crldp(&[full_name(&uri(INT_URL))]));
        assert_eq!(
            delta.explanation,
            "This certificate points to delta CRLs, which Rusty ASN.1 can't check."
        );

        let issuer = cert("int.pem").subject.der.clone();
        let indirect = leaf_check_with(
            oids::CRL_DISTRIBUTION_POINTS,
            &crldp(&[tlv(0xa2, &tlv(0xa4, &issuer))]),
        );
        assert_eq!(
            indirect.explanation,
            "This certificate's CRLs come from another issuer (indirect CRL), which Rusty ASN.1 can't check."
        );

        let reasons = leaf_check_with(
            oids::CRL_DISTRIBUTION_POINTS,
            &crldp(&[[full_name(&uri(INT_URL)), tlv(0x81, &[0x07, 0x80])].concat()]),
        );
        assert_eq!(
            reasons.explanation,
            "This certificate's CRLs are split by reason, which Rusty ASN.1 can't check."
        );

        let relative = leaf_check_with(oids::CRL_DISTRIBUTION_POINTS, &crldp(&[relative_name()]));
        assert_eq!(
            relative.explanation,
            "This certificate names its CRL relative to the CRL issuer, which Rusty ASN.1 can't check."
        );
    }

    #[test]
    fn a_distribution_point_without_names_matches_nothing() {
        // Only a cRLIssuer: the leaf's distribution-point names are just its
        // issuer's name, which the URI-scoped CRL doesn't list.
        let issuer = cert("int.pem").subject.der.clone();
        let leaf = with_cert_ext(
            &cert("leaf.pem"),
            oids::CRL_DISTRIBUTION_POINTS,
            false,
            &crldp(&[tlv(0xa2, &tlv(0xa4, &issuer))]),
        );
        assert_eq!(crl_scope(&crl("int-idp.crl"), &leaf), Scope::DoesNotCover);
    }

    // ----- CRL scope -----

    #[test]
    fn crl_scope_rules() {
        let leaf = cert("leaf.pem");
        let int = cert("int.pem");
        let int2 = cert("int2.pem");
        let base = crl("int.crl");
        let scope = |c: &Crl, cert: &Certificate| crl_scope(c, cert);

        assert_eq!(scope(&base, &leaf), Scope::Covers);
        let delta = with_crl_ext(
            base.clone(),
            oids::DELTA_CRL_INDICATOR,
            true,
            &[0x02, 0x01, 0x01],
        );
        assert_eq!(scope(&delta, &leaf), Scope::Unsupported("is a delta CRL"));
        let fresh = with_crl_ext(
            base.clone(),
            oids::FRESHEST_CRL,
            false,
            &crldp(&[full_name(&uri(INT_URL))]),
        );
        assert_eq!(
            scope(&fresh, &leaf),
            Scope::Unsupported("points to delta CRLs")
        );

        let idp_crl = |body: &[u8]| {
            with_crl_ext(
                base.clone(),
                oids::ISSUING_DISTRIBUTION_POINT,
                true,
                &idp(body),
            )
        };
        assert_eq!(
            scope(&idp_crl(&[0x84, 0x01, 0xff]), &leaf),
            Scope::Unsupported("is an indirect CRL")
        );
        assert_eq!(
            scope(&idp_crl(&relative_name()), &leaf),
            Scope::Unsupported("names its distribution point relative to the CRL issuer")
        );
        assert_eq!(
            scope(&idp_crl(&[0x85, 0x01, 0xff]), &leaf),
            Scope::Unsupported("is limited to attribute certificates")
        );
        assert_eq!(scope(&idp_crl(&[0x81, 0x01, 0xff]), &leaf), Scope::Covers);
        assert_eq!(
            scope(&idp_crl(&[0x81, 0x01, 0xff]), &int2),
            Scope::DoesNotCover
        );
        assert_eq!(scope(&idp_crl(&[0x82, 0x01, 0xff]), &int2), Scope::Covers);
        // A fullName of the issuer's directory name covers certificates
        // whatever their CRLDP says (RFC 5280 §6.3.2).
        let dir = full_name(&tlv(0xa4, &int.subject.der));
        assert_eq!(scope(&idp_crl(&dir), &leaf), Scope::Covers);
        assert_eq!(scope(&idp_crl(&dir), &int2), Scope::Covers);
        let other_dir = full_name(&tlv(0xa4, &leaf.subject.der));
        assert_eq!(scope(&idp_crl(&other_dir), &leaf), Scope::DoesNotCover);
        // The URI and a scope flag must both allow the certificate.
        let uri_ca_only = [full_name(&uri(INT_URL)), vec![0x82, 0x01, 0xff]].concat();
        assert_eq!(scope(&idp_crl(&uri_ca_only), &leaf), Scope::DoesNotCover);
        // Names of different forms never match, even with equal text.
        let dns = full_name(&tlv(0x82, INT_URL.as_bytes()));
        assert_eq!(scope(&idp_crl(&dns), &leaf), Scope::DoesNotCover);
    }

    #[test]
    fn idp_scope_matches_issuer_alt_names() {
        let ian = [
            0x30, 0x0e, 0x86, 0x0c, b'h', b't', b't', b'p', b':', b'/', b'/', b'c', b'a', b'.',
            b'x', b'y',
        ];
        let leaf = with_cert_ext(&cert("leaf.pem"), oids::ISSUER_ALT_NAME, false, &ian);
        let c = with_crl_ext(
            crl("int.crl"),
            oids::ISSUING_DISTRIBUTION_POINT,
            true,
            &idp(&full_name(&uri("http://ca.xy"))),
        );
        assert_eq!(crl_scope(&c, &leaf), Scope::Covers);
        assert_eq!(crl_scope(&c, &cert("leaf.pem")), Scope::DoesNotCover);
    }

    #[test]
    fn indirect_entries_are_unsupported() {
        let mut c = crl("int.crl");
        let issuer = tlv(0x30, &tlv(0xa4, &cert("root.pem").subject.der));
        c.entries[0]
            .extensions
            .push(extension(oids::CERTIFICATE_ISSUER, true, &issuer));
        assert_eq!(
            crl_scope(&reencode(&c), &cert("leaf.pem")),
            Scope::Unsupported("is an indirect CRL")
        );
    }

    // ----- usability -----

    fn leaf_result_with(target: &str, int_crl: Crl, mode: RevocationMode) -> ValidationResult {
        run_with(
            cert(target),
            vec![cert("int.pem")],
            vec![int_crl, crl("root.crl")],
            Vec::new(),
            mode,
            "2026-06-01",
        )
    }

    #[test]
    fn unusable_crls_are_explained() {
        let base = crl("int.crl");
        let reason = |c: Crl| {
            let r = leaf_result_with("leaf.pem", c, RevocationMode::BestEffort);
            assert_eq!(r.verdict, Verdict::Invalid);
            assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
            assert_eq!(r.certs[0].badge(), CertBadge::Invalid);
            expl(&r, 0, CheckKind::Revocation).to_string()
        };

        let odd = ObjectIdentifier::new_unwrap("1.2.3.4");
        assert_eq!(
            reason(with_crl_ext(base.clone(), odd, true, &[0x05, 0x00])),
            "The CRL from Rusty Test Issuing CA can't be used: it has a critical 1.2.3.4 extension Rusty ASN.1 doesn't understand."
        );
        // A non-critical unknown extension is fine.
        let r = leaf_result_with(
            "leaf.pem",
            with_crl_ext(base.clone(), odd, false, &[0x05, 0x00]),
            RevocationMode::Require,
        );
        assert_eq!(r.verdict, Verdict::Valid);

        let mut entry = base.clone();
        entry.entries[0]
            .extensions
            .push(extension(odd, true, &[0x05, 0x00]));
        assert_eq!(
            reason(reencode(&entry)),
            "The CRL from Rusty Test Issuing CA can't be used: an entry has a critical extension Rusty ASN.1 doesn't understand."
        );
        // Critical entry extensions Rusty ASN.1 understands are fine, as far
        // as the signature check (which the re-encoding breaks).
        let mut hold = base.clone();
        hold.entries[0].extensions.push(extension(
            oids::HOLD_INSTRUCTION_CODE,
            true,
            &[0x06, 0x01, 0x2a],
        ));
        assert_eq!(reason(reencode(&hold)), UNUSABLE_SIG);

        let mut algs = base.clone();
        algs.tbs_signature_alg.oid = oids::ECDSA_WITH_SHA256;
        assert_eq!(
            reason(algs),
            "The CRL from Rusty Test Issuing CA can't be used: its signature algorithm fields don't match."
        );

        let mut tampered = base.clone();
        let last = tampered.signature.len() - 1;
        tampered.signature[last] ^= 1;
        assert_eq!(reason(tampered), UNUSABLE_SIG);

        let unreadable = with_crl_ext(
            base.clone(),
            oids::ISSUING_DISTRIBUTION_POINT,
            true,
            &[0x04, 0x00],
        );
        assert_eq!(
            reason(unreadable),
            "The CRL from Rusty Test Issuing CA can't be used: its issuing distribution point extension can't be read."
        );

        // A CRL signed by another CA's key, under this CA's name.
        let mut forged = crl("root.crl");
        forged.issuer = cert("int.pem").subject.clone();
        assert_eq!(reason(forged), UNUSABLE_SIG);
    }

    #[test]
    fn unusable_reasons_are_joined() {
        let r = run_with(
            cert("leaf.pem"),
            vec![cert("int.pem")],
            vec![
                crl("int-stale.crl"),
                with_crl_ext(
                    crl("int.crl"),
                    oids::ISSUING_DISTRIBUTION_POINT,
                    true,
                    &[0x04, 0x00],
                ),
                crl("root.crl"),
            ],
            Vec::new(),
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: it expired on 2026-01-01 00:00:00 UTC; its issuing distribution point extension can't be read."
        );
    }

    #[test]
    fn issuer_without_crl_sign_cant_sign_crls() {
        // keyUsage keyCertSign only.
        let int = with_cert_ext(
            &cert("int.pem"),
            oids::KEY_USAGE,
            true,
            &[0x03, 0x02, 0x02, 0x04],
        );
        let r = run_with(
            cert("leaf.pem"),
            vec![int],
            vec![crl("int.crl"), crl("root.crl")],
            Vec::new(),
            RevocationMode::Require,
            "2026-06-01",
        );
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: Rusty Test Issuing CA isn't allowed to sign CRLs."
        );
        assert_eq!(r.verdict, Verdict::Invalid);
    }

    // ----- separate CRL signers -----

    fn signer_run(
        target: &str,
        pool: Vec<Arc<Certificate>>,
        crls: &[&str],
        mode: RevocationMode,
    ) -> ValidationResult {
        run_with(
            cert(target),
            pool,
            crls.iter().map(|f| crl(f)).collect(),
            Vec::new(),
            mode,
            "2026-06-01",
        )
    }

    #[test]
    fn separate_crl_signer_that_chains_to_the_anchor() {
        let pool = || vec![cert("int.pem"), cert("int-crlsigner.pem")];
        let r = signer_run(
            "leaf-revoked.pem",
            pool(),
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::Require,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
        let r = signer_run(
            "leaf.pem",
            pool(),
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::Require,
        );
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01."
        );
    }

    #[test]
    fn separate_crl_signer_must_be_found_allowed_and_valid() {
        // Not offered.
        let r = signer_run(
            "leaf-revoked.pem",
            vec![cert("int.pem")],
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::Require,
        );
        assert_eq!(expl(&r, 0, CheckKind::Revocation), UNUSABLE_SIG);
        assert_eq!(r.verdict, Verdict::Invalid);

        // Its key usage lacks cRLSign (digitalSignature only).
        let signer = cert("int-crlsigner.pem");
        let no_crl_sign = with_cert_ext(&signer, oids::KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let r = signer_run(
            "leaf.pem",
            vec![cert("int.pem"), no_crl_sign],
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::Require,
        );
        assert_eq!(expl(&r, 0, CheckKind::Revocation), UNUSABLE_SIG);

        // It doesn't validate: expired at the validation time.
        let mut expired = (*signer).clone();
        expired.not_after = t("2025-02-01");
        let r = signer_run(
            "leaf.pem",
            vec![cert("int.pem"), Arc::new(expired)],
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::BestEffort,
        );
        assert_eq!(expl(&r, 0, CheckKind::Revocation), UNUSABLE_SIG);

        // Under Require its own revocation must be checked too: without the
        // root's CRL its status is unknown, so its CRL can't be relied on,
        // and that is never a pass (ruling F-e).
        let r = signer_run(
            "leaf.pem",
            vec![cert("int.pem"), cert("int-crlsigner.pem")],
            &["int-by-signer.crl"],
            RevocationMode::Require,
        );
        assert_eq!(expl(&r, 0, CheckKind::Revocation), SIGNER_STATUS);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        let r = signer_run(
            "leaf.pem",
            vec![cert("int.pem"), cert("int-crlsigner.pem")],
            &["int-by-signer.crl"],
            RevocationMode::BestEffort,
        );
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Pass);
    }

    /// Certificates named like the issuing CA, allowed to sign CRLs, whose
    /// keys (int2's) verify nothing the tests sign.
    fn lookalikes(count: u8) -> Vec<Arc<Certificate>> {
        let int = cert("int.pem");
        (0..count)
            .map(|i| {
                let mut c = (*cert("int2.pem")).clone();
                c.subject = int.subject.clone();
                c.der.push(i); // a distinct fingerprint
                c.rehash();
                Arc::new(c)
            })
            .collect()
    }

    #[test]
    fn separate_crl_signer_search_is_capped() {
        let int = cert("int.pem");
        let root = cert("root.pem");
        let anchors = TrustAnchors::new("Test anchors", vec![root.clone()]);
        let leaf = cert("leaf-revoked.pem");
        let run = |count: u8, by_signer: Crl| {
            let mut pool = lookalikes(count);
            pool.push(cert("int-crlsigner.pem"));
            let pool = CertPool::new("bundle.pem", pool);
            let input = input_for(
                &anchors,
                &pool,
                vec![by_signer, crl("root.crl")],
                RevocationMode::Require,
            );
            check(
                &leaf,
                &int.spki,
                Some(&int),
                None,
                &input,
                Some(&root),
                0,
                &ValidationCache::default(),
            )
            .explanation
        };
        let revoked = "Revoked on 2025-06-01 00:00:00 UTC (key compromise).";
        // The signer whose key identifier the CRL names is tried first, so
        // look-alikes can't crowd it out.
        assert_eq!(
            run(MAX_SIGNERS as u8 + 4, crl("int-by-signer.crl")),
            revoked
        );
        // Without an authority key identifier, the cap decides.
        let mut no_aki = crl("int-by-signer.crl");
        no_aki
            .extensions
            .retain(|e| e.oid != oids::AUTHORITY_KEY_IDENTIFIER);
        assert_eq!(run(MAX_SIGNERS as u8 - 1, no_aki.clone()), revoked);
        // One more candidate than the per-CRL limit: the search stops short,
        // which is never read as "doesn't verify".
        assert_eq!(
            run(MAX_SIGNERS as u8, no_aki),
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it tries at most 8 CRL signing certificates per CRL, and more were offered."
        );
    }

    #[test]
    fn separate_crl_signer_with_an_unsupported_path_is_unsupported() {
        // policyConstraints on the signer makes its own path Unsupported, so
        // its CRL can't be relied on, and that is never a pass or a Fail.
        let signer = with_cert_ext(
            &cert("int-crlsigner.pem"),
            oids::POLICY_CONSTRAINTS,
            false,
            &[0x30, 0x03, 0x80, 0x01, 0x00],
        );
        let r = signer_run(
            "leaf-revoked.pem",
            vec![cert("int.pem"), signer],
            &["int-by-signer.crl", "root.crl"],
            RevocationMode::Require,
        );
        assert_eq!(r.verdict, Verdict::Unsupported);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA is signed by a separate CRL signing certificate whose path uses features, which Rusty ASN.1 can't check."
        );
    }

    #[test]
    fn separate_crl_signer_under_another_anchor_is_refused() {
        let run_in = |signer: &str, mode: RevocationMode| {
            let anchors = TrustAnchors::new(
                "Test anchors",
                vec![cert("root.pem"), cert("other-root.pem")],
            );
            let pool = CertPool::new("bundle.pem", vec![cert("int.pem"), cert(signer)]);
            let mut input = input_for(
                &anchors,
                &pool,
                vec![crl("int-by-signer.crl"), crl("root.crl")],
                mode,
            );
            input.target = cert("leaf-revoked.pem");
            validate(&input)
        };
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            // Same key, certified by the leaf's own anchor: accepted.
            let same = run_in("int-crlsigner.pem", mode);
            assert_eq!(same.certs[0].badge(), CertBadge::Revoked, "{mode:?}");
            // Same key, certified only by another trusted anchor: refused.
            // Under BestEffort that signer's path validates (Other Root has
            // no CRL, so its revocation is just not checked), so only the
            // same-anchor rule refuses it.
            let other = run_in("int-crlsigner-other.pem", mode);
            assert_eq!(
                expl(&other, 0, CheckKind::Revocation),
                UNUSABLE_SIG,
                "{mode:?}"
            );
            assert_eq!(other.verdict, Verdict::Invalid, "{mode:?}");
        }
    }

    /// int.crl with the reason code of its one entry (serial 0x1001) set to
    /// `code`. The signature covers the original bytes, so it still verifies.
    fn int_crl_with_reason(code: u8) -> Crl {
        let mut c = crl("int.crl");
        let e = c.entries[0]
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::REASON_CODE)
            .unwrap();
        e.value = vec![0x0a, 0x01, code];
        c
    }

    #[test]
    fn certificate_hold_is_revoked() {
        let r = leaf_result_with(
            "leaf-revoked.pem",
            int_crl_with_reason(6),
            RevocationMode::Require,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (certificate hold)."
        );
    }

    #[test]
    fn remove_from_crl_in_a_complete_crl_is_unusable() {
        let r = leaf_result_with(
            "leaf-revoked.pem",
            int_crl_with_reason(8),
            RevocationMode::Require,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Invalid);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: it marks this certificate as removed from the CRL, which only a delta CRL may do."
        );
        // Certificates it doesn't list are judged as usual.
        let r = leaf_result_with("leaf.pem", int_crl_with_reason(8), RevocationMode::Require);
        assert_eq!(r.verdict, Verdict::Valid);
    }

    #[test]
    fn crl_without_next_update_is_unusable_only_under_require() {
        let mut c = crl("int.crl");
        c.next_update = None;
        let c = reencode(&c);
        let r = leaf_result_with("leaf.pem", c.clone(), RevocationMode::Require);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: it has no next update date, so Rusty ASN.1 can't tell whether it's current."
        );
        // Under BestEffort it gets as far as the signature, which the
        // re-encoding broke.
        let r = leaf_result_with("leaf.pem", c, RevocationMode::BestEffort);
        assert_eq!(expl(&r, 0, CheckKind::Revocation), UNUSABLE_SIG);
    }

    /// leaf.pem (or leaf-revoked.pem) expiring on 2025-05-15, before int.crl
    /// was issued on 2025-06-01, validated on 2025-04-01.
    fn short_lived(target: &str, int_crl: Crl, mode: RevocationMode) -> ValidationResult {
        let mut leaf = (*cert(target)).clone();
        leaf.not_after = t("2025-05-15");
        run_with(
            Arc::new(leaf),
            vec![cert("int.pem")],
            vec![int_crl, crl("root.crl")],
            Vec::new(),
            mode,
            "2025-04-01",
        )
    }

    fn generalized(day: &str) -> Vec<u8> {
        tlv(0x18, t(day).format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }

    #[test]
    fn crl_issued_after_the_certificate_expired_may_have_dropped_it() {
        let be = short_lived("leaf.pem", crl("int.crl"), RevocationMode::BestEffort);
        assert_eq!(status(&be, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(
            expl(&be, 0, CheckKind::Revocation),
            "Not checked: every CRL from Rusty Test Issuing CA was issued after this certificate expired, so it may no longer list it."
        );
        assert_eq!(be.verdict, Verdict::Valid);
        let req = short_lived("leaf.pem", crl("int.crl"), RevocationMode::Require);
        assert_eq!(status(&req, 0, CheckKind::Revocation), Status::Fail);
        assert_eq!(
            expl(&req, 0, CheckKind::Revocation),
            "Every CRL from Rusty Test Issuing CA was issued after this certificate expired, so it may no longer list it."
        );
        assert_eq!(req.certs[0].badge(), CertBadge::Invalid);

        // ExpiredCertsOnCRL dated on or before notAfter keeps expired
        // certificates listed, so the CRL can be used.
        let keeps = with_crl_ext(
            crl("int.crl"),
            oids::EXPIRED_CERTS_ON_CRL,
            false,
            &generalized("2025-01-01"),
        );
        let r = short_lived("leaf.pem", keeps, RevocationMode::Require);
        assert_eq!(r.verdict, Verdict::Valid);
        let too_late = with_crl_ext(
            crl("int.crl"),
            oids::EXPIRED_CERTS_ON_CRL,
            false,
            &generalized("2025-05-20"),
        );
        let r = short_lived("leaf.pem", too_late, RevocationMode::Require);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        // An unreadable ExpiredCertsOnCRL makes the CRL unusable.
        let bad = with_crl_ext(
            crl("int.crl"),
            oids::EXPIRED_CERTS_ON_CRL,
            false,
            &[0x04, 0x00],
        );
        let r = short_lived("leaf.pem", bad, RevocationMode::BestEffort);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "The CRL from Rusty Test Issuing CA can't be used: its expired certificates on CRL extension can't be read."
        );

        // A later CRL that still lists the certificate is evidence enough.
        let mut lists = crl("int.crl");
        lists.entries[0].revocation_date = t("2025-03-01");
        let r = short_lived("leaf-revoked.pem", lists, RevocationMode::BestEffort);
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
    }

    #[test]
    fn the_revoked_badge_needs_a_revocation_not_its_wording() {
        let leaf = cert("leaf.pem");
        let report = |c: Check| crate::validate::CertReport {
            cert: leaf.clone(),
            source: "target".into(),
            is_anchor: false,
            checks: vec![c],
            link: None,
            validity: crate::validate::ValidityState::Current,
        };
        let worded = Check::new(
            CheckKind::Revocation,
            Status::Fail,
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise).",
        );
        assert_eq!(report(worded).badge(), CertBadge::Invalid);
    }

    /// `count` CRLs named like the issuing CA, each different, none signed.
    fn bogus_crls(count: u32) -> Vec<Crl> {
        let base = crl("int.crl");
        (0..count)
            .map(|i| {
                let mut c = base.clone();
                // +1: re-encoding int.crl unchanged gives int.crl itself.
                c.this_update += chrono::Duration::seconds(i64::from(i) + 1);
                reencode(&c)
            })
            .collect()
    }

    /// Validates leaf.pem under Require with `pool` and `crls`, counting work.
    fn counted(
        target: &str,
        pool: Vec<Arc<Certificate>>,
        crls: Vec<Crl>,
    ) -> (ValidationResult, ValidationCache) {
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", pool);
        let mut input = input_for(&anchors, &pool, crls, RevocationMode::Require);
        input.target = cert(target);
        let cache = ValidationCache::default();
        let r = crate::validate::validate_with(&input, &cache);
        (r, cache)
    }

    #[test]
    fn each_crl_signature_is_checked_once_per_validation() {
        // One CRL per CA: one verification each.
        let (r, cache) = counted(
            "leaf.pem",
            vec![cert("int.pem")],
            vec![crl("int.crl"), crl("root.crl")],
        );
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(cache.signature_checks(), 2);
        // The same CRL offered 50 times is still checked once.
        let mut crls: Vec<Crl> = (0..50).map(|_| crl("int.crl")).collect();
        crls.push(crl("root.crl"));
        let (r, cache) = counted("leaf.pem", vec![cert("int.pem")], crls);
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(cache.signature_checks(), 2);
        // Look-alike issuers add candidate paths; each (CRL, issuer) pair is
        // verified once, and the valid path still wins.
        let mut pool = lookalikes(8);
        pool.push(cert("int.pem"));
        let (r, cache) = counted("leaf.pem", pool, vec![crl("int.crl"), crl("root.crl")]);
        assert_eq!(r.verdict, Verdict::Valid);
        assert!(
            cache.signature_checks() <= 2 + 8 + 8,
            "{}",
            cache.signature_checks()
        );
    }

    #[test]
    fn crl_work_is_capped_per_validation() {
        // The review's case: 200 bogus CRLs plus 8 look-alike signers.
        let mut pool = lookalikes(8);
        pool.push(cert("int.pem"));
        let mut crls = bogus_crls(200);
        crls.push(crl("root.crl"));
        let (r, cache) = counted("leaf.pem", pool, crls);
        assert!(
            cache.signature_checks() <= MAX_CRL_SIGNATURE_CHECKS,
            "{}",
            cache.signature_checks()
        );
        assert!(
            cache.signer_attempts() <= MAX_SIGNER_ATTEMPTS,
            "{}",
            cache.signer_attempts()
        );
        assert_ne!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert!(!r.certs[0].badge().eq(&CertBadge::Revoked));
    }

    #[test]
    fn too_many_crls_from_one_issuer_never_pass() {
        let cap = format!(
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it checks at most {MAX_CRLS_PER_ISSUER} CRLs from one issuer, and more were offered."
        );
        let crls = |real: &str| {
            let mut v = vec![crl(real)];
            v.extend(bogus_crls(MAX_CRLS_PER_ISSUER as u32));
            v.push(crl("root.crl"));
            v
        };
        let (r, _) = counted("leaf.pem", vec![cert("int.pem")], crls("int.crl"));
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(expl(&r, 0, CheckKind::Revocation), cap);
        // A revocation found among the CRLs checked still counts.
        let (r, _) = counted("leaf-revoked.pem", vec![cert("int.pem")], crls("int.crl"));
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        // At the cap exactly, the real CRL decides.
        let mut at_cap = vec![crl("int.crl")];
        at_cap.extend(bogus_crls(MAX_CRLS_PER_ISSUER as u32 - 1));
        at_cap.push(crl("root.crl"));
        let (r, _) = counted("leaf.pem", vec![cert("int.pem")], at_cap);
        assert_eq!(r.verdict, Verdict::Valid);
    }

    #[test]
    fn crl_work_is_bounded_smoke() {
        // The review's case: 200 bogus CRLs plus 8 look-alike signers.
        let mut pool = lookalikes(8);
        pool.push(cert("int.pem"));
        let mut crls = bogus_crls(200);
        crls.push(crl("root.crl"));
        let start = std::time::Instant::now();
        let r = run_with(
            cert("leaf.pem"),
            pool,
            crls,
            Vec::new(),
            RevocationMode::Require,
            "2026-06-01",
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        assert_ne!(r.verdict, Verdict::Valid);
    }

    #[test]
    fn separate_crl_signers_are_searched_only_below_the_depth_cap() {
        let leaf = cert("leaf-revoked.pem");
        let int = cert("int.pem");
        let root = cert("root.pem");
        let anchors = TrustAnchors::new("Test anchors", vec![root.clone()]);
        let pool = CertPool::new("bundle.pem", vec![int.clone(), cert("int-crlsigner.pem")]);
        let input = input_for(
            &anchors,
            &pool,
            vec![crl("int-by-signer.crl"), crl("root.crl")],
            RevocationMode::Require,
        );
        let at0 = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            Some(&root),
            0,
            &ValidationCache::default(),
        );
        assert_eq!(at0.status, Status::Fail);
        assert_eq!(
            at0.explanation,
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
        // A signer's own path may need a separate signer too (a CA key
        // rollover under another), so one nested level still searches.
        let at1 = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            Some(&root),
            1,
            &ValidationCache::default(),
        );
        assert_eq!(at1.explanation, at0.explanation);
        let at_cap = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            Some(&root),
            MAX_SIGNER_DEPTH,
            &ValidationCache::default(),
        );
        // A signer is on offer but can't be followed: a limit, never a pass.
        assert_eq!(at_cap.status, Status::Unsupported);
        assert_eq!(
            at_cap.explanation,
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it follows CRL signing certificates at most 2 levels deep, and this CRL needed another."
        );
        // Without an anchor (a partial path) there is nothing to chain to.
        let none = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            None,
            0,
            &ValidationCache::default(),
        );
        assert_eq!(none.explanation, UNUSABLE_SIG);
        // Without the issuer's certificate, its key alone is never enough.
        // (No certificates on offer: at the cap, any would be a limit.)
        let empty = CertPool::new("bundle.pem", Vec::new());
        let missing = check(
            &leaf,
            &int.spki,
            None,
            None,
            &input_for(
                &anchors,
                &empty,
                vec![crl("int.crl")],
                RevocationMode::Require,
            ),
            Some(&root),
            MAX_SIGNER_DEPTH,
            &ValidationCache::default(),
        );
        assert_eq!(missing.status, Status::Fail);
        assert_eq!(
            missing.explanation,
            "The CRL from CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US can't be used: it isn't signed by CN=Rusty Test Issuing CA, O=Rusty ASN.1 Tests, C=US or by a valid CRL signing certificate that chains to the same trust anchor."
        );
    }

    // ----- a truncated judgement never passes (ruling T10-j) -----

    /// leaf-revoked under `mode` at 2025-07-01, with int-stale.crl (usable
    /// then, lists nothing), `junk` unsigned CRLs, then int-by-signer.crl
    /// (signed by the separate signer, revokes the leaf).
    fn crowded(pool: Vec<Arc<Certificate>>, junk: u32, mode: RevocationMode) -> ValidationResult {
        let mut crls = vec![crl("int-stale.crl")];
        crls.extend(bogus_crls(junk));
        crls.push(crl("int-by-signer.crl"));
        crls.push(crl("root.crl"));
        run_with(
            cert("leaf-revoked.pem"),
            pool,
            crls,
            Vec::new(),
            mode,
            "2025-07-01",
        )
    }

    #[test]
    fn an_older_crl_never_hides_a_newer_revocation() {
        let r = crowded(
            vec![cert("int.pem"), cert("int-crlsigner.pem")],
            0,
            RevocationMode::Require,
        );
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Revoked on 2025-06-01 00:00:00 UTC (key compromise)."
        );
    }

    #[test]
    fn exhausting_the_signer_attempt_budget_blocks_a_pass() {
        // Re-review (a): 7 look-alikes and 2 unsigned CRLs spend all 16
        // attempts before the revoking CRL's real signer is reached.
        let mut pool = vec![cert("int.pem"), cert("int-crlsigner.pem")];
        pool.extend(lookalikes(7));
        let r = crowded(pool, 2, RevocationMode::Require);
        assert_ne!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it stopped trying CRL signing certificates after 16 in this validation."
        );
    }

    #[test]
    fn look_alikes_copying_the_signer_key_id_block_a_pass() {
        // Re-review (b): 8 look-alikes with the real signer's SKI come first.
        let signer = cert("int-crlsigner.pem");
        let ski = signer
            .extension(&oids::SUBJECT_KEY_IDENTIFIER)
            .unwrap()
            .value
            .clone();
        let mut pool = vec![cert("int.pem")];
        pool.extend(
            lookalikes(8)
                .iter()
                .map(|c| with_cert_ext(c, oids::SUBJECT_KEY_IDENTIFIER, false, &ski)),
        );
        pool.push(signer);
        let r = crowded(pool, 0, RevocationMode::Require);
        assert_ne!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it tries at most 8 CRL signing certificates per CRL, and more were offered."
        );
    }

    #[test]
    fn exhausting_the_signature_budget_blocks_a_pass() {
        // Re-review (c): one verification left; int-stale.crl takes it.
        let leaf = cert("leaf-revoked.pem");
        let int = cert("int.pem");
        let root = cert("root.pem");
        let anchors = TrustAnchors::new("Test anchors", vec![root.clone()]);
        let pool = CertPool::new("bundle.pem", vec![int.clone()]);
        let mut input = input_for(
            &anchors,
            &pool,
            vec![crl("int-stale.crl"), crl("int.crl")],
            RevocationMode::Require,
        );
        input.time = t("2025-07-01");
        let cache = ValidationCache::default();
        cache.signature_checks.set(MAX_CRL_SIGNATURE_CHECKS - 1);
        let c = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            Some(&root),
            0,
            &cache,
        );
        assert_ne!(c.status, Status::Pass);
        assert_eq!(c.status, Status::Unsupported);
        assert_eq!(
            c.explanation,
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it stopped checking CRL signatures after 128 in this validation."
        );
    }

    #[test]
    fn a_cut_short_crl_judgement_blocks_an_ocsp_pass() {
        // As in exhausting_the_signer_attempt_budget_blocks_a_pass, with a
        // good OCSP answer: the CRL that went unjudged may revoke it.
        let mut pool = vec![cert("int.pem"), cert("int-crlsigner.pem")];
        pool.extend(lookalikes(7));
        let mut crls = vec![crl("int-stale.crl")];
        crls.extend(bogus_crls(2));
        crls.push(crl("int-by-signer.crl"));
        crls.push(crl("root.crl"));
        let leaf = cert("leaf-revoked.pem");
        let evidence = vec![ocsp_for(
            &leaf,
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        )];
        let r = run_with(
            leaf,
            pool,
            crls,
            evidence,
            RevocationMode::BestEffort,
            "2025-07-01",
        );
        assert_ne!(r.verdict, Verdict::Valid);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it stopped trying CRL signing certificates after 16 in this validation."
        );
    }

    #[test]
    fn a_spent_signature_budget_blocks_an_ocsp_pass_over_delta_crls() {
        // Step 3 (T12-d): the CRL listing the certificate can't be verified
        // once the budget is spent, so the good answer can't stand alone.
        let leaf = with_cert_ext(
            &cert("leaf-revoked.pem"),
            oids::FRESHEST_CRL,
            false,
            &crldp(&[full_name(&uri(INT_URL))]),
        );
        let int = cert("int.pem");
        let root = cert("root.pem");
        let anchors = TrustAnchors::new("Test anchors", vec![root.clone()]);
        let pool = CertPool::new("bundle.pem", vec![int.clone()]);
        let mut input = input_for(
            &anchors,
            &pool,
            vec![crl("int.crl")],
            RevocationMode::BestEffort,
        );
        input.ocsp = vec![ocsp_for(
            &leaf,
            "http://ocsp.example.test",
            Ok(OcspStatus::Good),
        )];
        let cache = ValidationCache::default();
        cache.signature_checks.set(MAX_CRL_SIGNATURE_CHECKS);
        let c = check(
            &leaf,
            &int.spki,
            Some(&int),
            None,
            &input,
            Some(&root),
            0,
            &cache,
        );
        assert_eq!(c.status, Status::Unsupported);
        assert_eq!(
            c.explanation,
            "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it stopped checking CRL signatures after 128 in this validation."
        );
    }

    // ----- a signer's path build cut short never passes (ruling T10-k) -----

    const BY_SUB_SIGNER_REVOKED: &str = "Revoked on 2025-06-01 00:00:00 UTC (key compromise).";

    /// leaf-revoked under `mode` at 2025-07-01. int-stale.crl (usable then,
    /// lists nothing) comes first; int-by-sub-signer.crl revokes the leaf and
    /// is signed by int-crlsigner-sub.pem, a CRL signer under Rusty Signer
    /// Sub CA. `fakes` go into the pool ahead of the real certificates.
    fn signer_under_sub(fakes: Vec<Arc<Certificate>>, mode: RevocationMode) -> ValidationResult {
        let mut pool = fakes;
        pool.extend([
            cert("int.pem"),
            cert("signer-sub.pem"),
            cert("int-crlsigner-sub.pem"),
        ]);
        let crls = [
            "int-stale.crl",
            "int-by-sub-signer.crl",
            "signer-sub.crl",
            "root.crl",
        ];
        run_with(
            cert("leaf-revoked.pem"),
            pool,
            crls.iter().map(|f| crl(f)).collect(),
            Vec::new(),
            mode,
            "2025-07-01",
        )
    }

    /// The re-review's attack: `n` certificates named like Rusty Signer Sub
    /// CA, issued under the root's name, with its subject key identifier but
    /// int2's key.
    fn sub_look_alikes(n: u16) -> Vec<Arc<Certificate>> {
        let sub = cert("signer-sub.pem");
        let ski = sub
            .extension(&oids::SUBJECT_KEY_IDENTIFIER)
            .unwrap()
            .clone();
        (0..n)
            .map(|i| {
                let mut c = (*cert("int2.pem")).clone();
                c.subject = sub.subject.clone();
                c.issuer = sub.issuer.clone();
                c.extensions
                    .retain(|e| e.oid != oids::SUBJECT_KEY_IDENTIFIER);
                c.extensions.push(ski.clone());
                c.der.extend(i.to_be_bytes());
                c.rehash();
                Arc::new(c)
            })
            .collect()
    }

    #[test]
    fn a_crl_signer_under_an_intermediate_is_followed() {
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            let r = signer_under_sub(Vec::new(), mode);
            assert_eq!(r.verdict, Verdict::Invalid, "{mode:?}");
            assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
            assert_eq!(expl(&r, 0, CheckKind::Revocation), BY_SUB_SIGNER_REVOKED);
        }
    }

    #[test]
    fn look_alike_intermediates_never_hide_a_crl_signer() {
        // Re-review (round 3): 64 or more of them used to fill the path cap
        // before the real Signer Sub CA, so the revoking CRL was dropped and
        // int-stale.crl passed. Their key doesn't verify the signer, so the
        // real issuer is tried first.
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            for n in [63, 64, 100] {
                let r = signer_under_sub(sub_look_alikes(n), mode);
                let e = expl(&r, 0, CheckKind::Revocation);
                assert_ne!(r.verdict, Verdict::Valid, "{n} {mode:?}: {e}");
                assert_eq!(r.certs[0].badge(), CertBadge::Revoked, "{n} {mode:?}: {e}");
                assert_eq!(e, BY_SUB_SIGNER_REVOKED);
            }
        }
    }

    #[test]
    fn intermediates_copying_the_real_key_block_a_pass() {
        // Copies of Rusty Signer Sub CA, its key included, that may only sign
        // CRLs. (A real attacker's copies would carry a broken signature
        // instead; either way their paths fail.) Their key verifies the CRL
        // signer, so they rank with the real one and, first in the pool,
        // can fill the path cap: then no pass is possible.
        let sub = cert("signer-sub.pem");
        let copies = |n: u16| -> Vec<Arc<Certificate>> {
            (0..n)
                .map(|i| {
                    let mut c =
                        (*with_cert_ext(&sub, oids::KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x02]))
                            .clone();
                    c.der.extend(i.to_be_bytes());
                    c.rehash();
                    Arc::new(c)
                })
                .collect()
        };
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            // 63 leave room for the real path.
            let r = signer_under_sub(copies(63), mode);
            assert_eq!(r.certs[0].badge(), CertBadge::Revoked, "{mode:?}");
            let r = signer_under_sub(copies(64), mode);
            assert_ne!(r.verdict, Verdict::Valid, "{mode:?}");
            assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Unsupported);
            assert_eq!(
                expl(&r, 0, CheckKind::Revocation),
                "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it builds at most 64 paths for a CRL signing certificate, and more were possible."
            );
        }
    }

    // ----- a CRL dropped at the signer depth cap never passes (ruling T10-m) -----

    #[test]
    fn a_crl_dropped_at_the_depth_cap_blocks_a_pass() {
        // Re-review (round 4): three nested separate CRL signers. The
        // Issuing CA's revoking CRL is signed by nested-s1 (under Nested X1),
        // X1's CRL by nested-s2 (under Nested X2), X2's CRL by nested-s3
        // (under the root). X2's CRL is judged at the depth cap, where its
        // signer can't be followed; that once failed nested-s2's path, then
        // nested-s1's, so the revoking CRL was dropped and int-stale.crl
        // passed.
        let pool = || {
            [
                "int.pem",
                "nested-x1.pem",
                "nested-x2.pem",
                "nested-s1.pem",
                "nested-s2.pem",
                "nested-s3.pem",
            ]
            .map(cert)
            .to_vec()
        };
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            for older_first in [true, false] {
                let mut crls = vec![crl("int-stale.crl"), crl("int-by-nested-s1.crl")];
                if !older_first {
                    crls.reverse();
                }
                crls.extend(["nested-x1-by-s2.crl", "nested-x2-by-s3.crl", "root.crl"].map(crl));
                let r = run_with(
                    cert("leaf-revoked.pem"),
                    pool(),
                    crls,
                    Vec::new(),
                    mode,
                    "2025-07-01",
                );
                let e = expl(&r, 0, CheckKind::Revocation);
                assert_ne!(r.verdict, Verdict::Valid, "{mode:?} {older_first}: {e}");
                assert_eq!(
                    status(&r, 0, CheckKind::Revocation),
                    Status::Unsupported,
                    "{mode:?} {older_first}: {e}"
                );
                assert_eq!(
                    e,
                    "Rusty ASN.1 reached a limit before it could check every CRL from Rusty Test Issuing CA: it follows CRL signing certificates at most 2 levels deep, and this CRL needed another."
                );
            }
        }
    }

    // ----- a signer whose own status is unknown never lets a pass through (ruling F-e) -----

    /// leaf-revoked at 2026-06-01, with int and the separate CRL signer
    /// int-crlsigner (CA:FALSE, under the root) on offer. int-by-signer.crl
    /// revokes the leaf; int-empty-old.crl is an older, genuine, empty CRL
    /// from int itself.
    fn signer_status_run(extra: Vec<Crl>, mode: RevocationMode) -> ValidationResult {
        let mut crls = vec![crl("int-by-signer.crl"), crl("int-empty-old.crl")];
        crls.extend(extra);
        run_with(
            cert("leaf-revoked.pem"),
            vec![cert("int.pem"), cert("int-crlsigner.pem")],
            crls,
            Vec::new(),
            mode,
            "2026-06-01",
        )
    }

    const SIGNER_STATUS: &str = "The CRL from Rusty Test Issuing CA relies on a separate CRL signing certificate that may itself be revoked, which Rusty ASN.1 can't check.";

    #[test]
    fn a_forged_crl_against_the_signer_never_hides_a_revocation() {
        // Final review C1, reproduction 1 (BestEffort, attacker-built): one
        // unsigned CRL "from the root", limited to end-entity certificates,
        // covers the CA:FALSE signer but not int. It makes the signer's own
        // revocation check fail, which once dropped the revoking CRL, so the
        // replayed older CRL passed the leaf.
        let junk = reencode(&with_crl_ext(
            crl("root.crl"),
            oids::ISSUING_DISTRIBUTION_POINT,
            true,
            &[0x30, 0x03, 0x81, 0x01, 0xff],
        ));
        let r = signer_status_run(Vec::new(), RevocationMode::BestEffort);
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        let r = signer_status_run(vec![junk], RevocationMode::BestEffort);
        let e = expl(&r, 0, CheckKind::Revocation);
        assert_ne!(r.verdict, Verdict::Valid, "{e}");
        assert_eq!(
            status(&r, 0, CheckKind::Revocation),
            Status::Unsupported,
            "{e}"
        );
        assert_eq!(e, SIGNER_STATUS);
    }

    #[test]
    fn a_signer_whose_revocation_cant_be_shown_blocks_a_pass() {
        // Final review C1, reproduction 2 (Require, no attacker): the root's
        // genuine CRL covers only CA certificates, so the signer's own
        // revocation can't be shown under Require.
        for extra in [vec![crl("root-idp-ca-only.crl")], Vec::new()] {
            let with_old = signer_status_run(extra.clone(), RevocationMode::Require);
            let e = expl(&with_old, 0, CheckKind::Revocation);
            assert_ne!(with_old.verdict, Verdict::Valid, "{e}");
            assert_eq!(e, SIGNER_STATUS);
            // Without the older CRL: the signer's key did verify the CRL, so
            // the text never says its signature doesn't.
            let alone = run_with(
                cert("leaf-revoked.pem"),
                vec![cert("int.pem"), cert("int-crlsigner.pem")],
                [vec![crl("int-by-signer.crl")], extra].concat(),
                Vec::new(),
                RevocationMode::Require,
                "2026-06-01",
            );
            assert_ne!(alone.verdict, Verdict::Valid);
            assert_eq!(expl(&alone, 0, CheckKind::Revocation), SIGNER_STATUS);
        }
    }

    // ----- an OCSP answer counts only while it is current (ruling F-f) -----

    /// A good answer about `c` from int, current from `this_update` to
    /// `next_update`.
    fn ocsp_between(
        c: &Certificate,
        this_update: DateTime<Utc>,
        next_update: Option<DateTime<Utc>>,
    ) -> OcspEvidence {
        let mut e = ocsp_for(c, "http://ocsp.example.test", Ok(OcspStatus::Good));
        e.this_update = Some(this_update);
        e.next_update = next_update;
        e
    }

    const OCSP_OUT_OF_DATE: &str = "Not checked: no CRL from Rusty Test Issuing CA was found. The OCSP responder couldn't confirm it either: its answer is out of date at the validation time.";

    #[test]
    fn a_good_ocsp_answer_counts_only_while_current() {
        // Final review C2: judged good at T1 (2026-05-01, next update a
        // week later), then reused at T2 = 2026-06-01. The CRL from int has
        // gone stale too, so only the old answer could make it pass.
        let leaf = cert("leaf.pem");
        let at = |ocsp: OcspEvidence, crls: &[&str], mode| {
            run_with(
                leaf.clone(),
                vec![cert("int.pem")],
                crls.iter().map(|f| crl(f)).collect(),
                vec![ocsp],
                mode,
                "2026-06-01",
            )
        };
        let old = ocsp_between(&leaf, t("2026-05-01"), Some(t("2026-05-08")));
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            let r = at(old.clone(), &["int-stale.crl", "root.crl"], mode);
            assert_ne!(r.verdict, Verdict::Valid, "{mode:?}");
            assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Fail);
        }
        let r = at(old.clone(), &["root.crl"], RevocationMode::BestEffort);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::NotChecked);
        assert_eq!(expl(&r, 0, CheckKind::Revocation), OCSP_OUT_OF_DATE);
        // An answer from after the validation time doesn't count either.
        let later = ocsp_between(&leaf, t("2026-06-02"), Some(t("2026-06-09")));
        let r = at(later, &["root.crl"], RevocationMode::BestEffort);
        assert_eq!(expl(&r, 0, CheckKind::Revocation), OCSP_OUT_OF_DATE);
        // One current at the validation time still passes.
        let current = ocsp_between(&leaf, t("2026-05-30"), Some(t("2026-06-06")));
        let r = at(current, &["root.crl"], RevocationMode::Require);
        assert_eq!(status(&r, 0, CheckKind::Revocation), Status::Pass);
        // A revocation stands whatever its answer's age: ignoring it could
        // only turn a failure into a pass.
        let mut revoked = old;
        revoked.outcome = Ok(OcspStatus::Revoked {
            time: t("2026-05-01"),
            reason: None,
        });
        let r = at(revoked, &["root.crl"], RevocationMode::BestEffort);
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
    }

    #[test]
    fn an_ocsp_answer_without_next_update_counts_for_a_day() {
        // Final review I1, in both modes.
        let leaf = cert("leaf.pem");
        let at = |this_update: &str, mode| {
            let ocsp = ocsp_between(&leaf, this_update.parse().unwrap(), None);
            run_with(
                leaf.clone(),
                vec![cert("int.pem")],
                vec![crl("root.crl")],
                vec![ocsp],
                mode,
                "2026-06-01",
            )
        };
        for mode in [RevocationMode::Require, RevocationMode::BestEffort] {
            let day_old = at("2026-05-31T00:00:00Z", mode);
            assert_eq!(status(&day_old, 0, CheckKind::Revocation), Status::Pass);
            // Never a pass: Not checked under BestEffort, a failure under
            // Require.
            let older = at("2026-05-30T23:00:00Z", mode);
            let expected = match mode {
                RevocationMode::Require => Status::Fail,
                _ => Status::NotChecked,
            };
            assert_eq!(status(&older, 0, CheckKind::Revocation), expected);
            assert!(
                expl(&older, 0, CheckKind::Revocation)
                    .ends_with("its answer is out of date at the validation time."),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn crls_are_found_by_issuer_name_not_by_scanning() {
        // Final review M11: many CRLs from other issuers cost nothing per
        // certificate checked.
        let mut others = Vec::new();
        for i in 0..200u32 {
            let mut c = crl("int.crl");
            c.issuer = crate::name::Name::from_der(&crate::name::encode_for_test(&[&[(
                "2.5.4.3",
                0x0c,
                &format!("Other CA {i}"),
            )]]))
            .unwrap();
            others.push(reencode(&c));
        }
        others.push(crl("int.crl"));
        others.push(crl("root.crl"));
        let anchors = TrustAnchors::new("Test anchors", vec![cert("root.pem")]);
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input_for(&anchors, &pool, others, RevocationMode::Require);
        input.target = cert("leaf.pem");
        let cache = ValidationCache::default();
        let r = crate::validate::validate_with(&input, &cache);
        assert_eq!(r.verdict, Verdict::Valid);
        // One CRL from each of the two issuers checked.
        assert!(cache.crls_visited() <= 4, "{}", cache.crls_visited());
    }

    // ----- an OCSP revocation dated after the validation time (N2) -----

    #[test]
    fn an_ocsp_revocation_after_the_validation_time_is_not_a_revocation() {
        // Like a CRL entry dated later: at the validation time the
        // certificate wasn't revoked yet, so the answer counts as good,
        // and only while it is current.
        let leaf = cert("leaf.pem");
        let revoked_2030 = Ok(OcspStatus::Revoked {
            time: t("2030-01-01"),
            reason: None,
        });
        let mut current = ocsp_between(&leaf, t("2026-05-30"), Some(t("2026-06-06")));
        current.outcome = revoked_2030.clone();
        let run = |e: OcspEvidence| {
            run_with(
                leaf.clone(),
                vec![cert("int.pem")],
                vec![crl("root.crl")],
                vec![e],
                RevocationMode::BestEffort,
                "2026-06-01",
            )
        };
        let r = run(current);
        let c = find(&r, 0, CheckKind::Revocation);
        assert!(!c.revoked);
        assert_eq!(c.status, Status::Pass);
        assert_eq!(
            c.explanation,
            "Not revoked according to the OCSP responder at http://ocsp.example.test."
        );
        let mut stale = ocsp_between(&leaf, t("2030-01-01"), Some(t("2030-01-08")));
        stale.outcome = revoked_2030;
        let r = run(stale);
        let c = find(&r, 0, CheckKind::Revocation);
        assert!(!c.revoked);
        assert_eq!(c.status, Status::NotChecked);
        assert!(
            c.explanation
                .ends_with("its answer is out of date at the validation time."),
            "{}",
            c.explanation
        );
    }

    #[test]
    fn a_signer_revoked_only_later_still_signs_a_revoking_crl() {
        // Fix-wave re-review N2: the separate CRL signer is reported revoked
        // by OCSP as of 2030, after the validation time. That once read as
        // a genuine revocation, so under F-e the signer was "not found",
        // its CRL revoking the leaf was dropped and an older CRL passed.
        let signer = cert("int-crlsigner.pem");
        let root = cert("root.pem");
        for mode in [RevocationMode::BestEffort, RevocationMode::Require] {
            let ocsp = OcspEvidence {
                url: "http://ocsp.example.test".into(),
                cert_sha256: signer.fingerprint_sha256(),
                issuer_spki_sha256: root.spki.sha256(),
                outcome: Ok(OcspStatus::Revoked {
                    time: t("2030-01-01"),
                    reason: None,
                }),
                this_update: Some(t("2030-01-01")),
                next_update: Some(t("2030-01-08")),
            };
            let r = run_with(
                cert("leaf-revoked.pem"),
                vec![cert("int.pem"), signer.clone()],
                vec![
                    crl("int-by-signer.crl"),
                    crl("int-empty-old.crl"),
                    crl("root.crl"),
                ],
                vec![ocsp],
                mode,
                "2026-06-01",
            );
            let e = expl(&r, 0, CheckKind::Revocation);
            assert_ne!(r.verdict, Verdict::Valid, "{mode:?}: {e}");
            assert_eq!(r.certs[0].badge(), CertBadge::Revoked, "{mode:?}: {e}");
        }
    }
}
