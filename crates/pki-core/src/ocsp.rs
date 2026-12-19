//! OCSP responses. Task 12 fills in requests and parsing.

use chrono::{DateTime, Utc};

use crate::crl::RevocationReason;

/// What an OCSP responder said about one certificate.
#[derive(Debug, Clone)]
pub enum OcspStatus {
    Good,
    Revoked {
        time: DateTime<Utc>,
        reason: Option<RevocationReason>,
    },
    Unknown,
}
