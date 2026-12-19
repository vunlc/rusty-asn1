//! Revocation checks. CRL processing arrives with Task 10; until then only
//! `Off` is honoured and any other mode never passes.

use std::sync::Arc;

use crate::cert::Certificate;
use crate::key::{DsaParams, Spki};

use super::{Check, CheckKind, RevocationMode, Status, ValidationInput};

/// The revocation check for `cert`, a non-anchor certificate whose issuer is
/// known. `anchor` is `None` on a partial path; `depth` is 0 except while
/// validating a CRL signer.
pub(crate) fn check(
    _cert: &Certificate,
    _issuer_key: &Spki,
    _issuer_cert: Option<&Certificate>,
    _issuer_dsa: Option<&DsaParams>,
    input: &ValidationInput,
    _anchor: Option<&Arc<Certificate>>,
    _depth: u8,
) -> Check {
    match input.revocation {
        RevocationMode::Off => Check::new(
            CheckKind::Revocation,
            Status::NotChecked,
            "Revocation checking is off.",
        ),
        RevocationMode::BestEffort => Check::new(
            CheckKind::Revocation,
            Status::NotChecked,
            "Not checked: Rusty ASN.1 can't read CRLs yet.",
        ),
        RevocationMode::Require => Check::new(
            CheckKind::Revocation,
            Status::Unsupported,
            "Revocation checking is required, but Rusty ASN.1 can't read CRLs yet.",
        ),
    }
}
