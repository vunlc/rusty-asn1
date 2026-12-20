//! OCSP requests and responses (RFC 6960).
//!
//! A response counts only when its signature verifies over the original
//! `tbsResponseData` bytes, with the issuer's key or a delegated responder
//! that the issuer certified for OCSP signing, when it answers about exactly
//! this certificate of this issuer, and when it is current. Anything else is
//! an error, never `Good`.

use chrono::{DateTime, Duration, Utc};
use der::asn1::{Any, OctetString};
use der::{Decode, Encode};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::certificate::Rfc5280;
use x509_cert::serial_number::SerialNumber;
use x509_ocsp::{
    CertId, CertStatus, OcspGeneralizedTime, OcspRequest, OcspResponse, OcspResponseStatus,
    Request, ResponseData, SingleResponse, TbsRequest, Version,
};

use crate::alg::read_algorithm;
use crate::cert::Certificate;
use crate::crl::RevocationReason;
use crate::der_util::{DerReader, bit_string};
use crate::key::dsa_params;
use crate::oids;
use crate::sig::{self, SigOutcome};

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

/// A checked answer and the period it is current for.
#[derive(Debug, Clone)]
pub struct OcspAnswer {
    pub status: OcspStatus,
    pub this_update: DateTime<Utc>,
    pub next_update: Option<DateTime<Utc>>,
}

/// How far thisUpdate and nextUpdate may be off the validation time.
const CLOCK_SKEW: Duration = Duration::minutes(5);

/// How long an answer without nextUpdate stays current after its
/// thisUpdate. Requests carry no nonce and travel over plain HTTP, so an
/// answer that never expires could be replayed for ever (final review I1).
const NO_NEXT_UPDATE_LIFETIME: Duration = Duration::hours(24);

/// Whether an answer issued at `this_update`, to be replaced by
/// `next_update`, is current at `time`, give or take [`CLOCK_SKEW`]. Without
/// a nextUpdate it is current for [`NO_NEXT_UPDATE_LIFETIME`].
pub(crate) fn is_current(
    this_update: DateTime<Utc>,
    next_update: Option<DateTime<Utc>>,
    time: DateTime<Utc>,
) -> bool {
    let until = next_update.unwrap_or(this_update + NO_NEXT_UPDATE_LIFETIME);
    this_update <= time + CLOCK_SKEW && time - CLOCK_SKEW <= until
}

/// At most this many certificates in a response are tried as the responder.
const MAX_RESPONDER_CERTS: usize = 8;

/// The DER INTEGER for `cert`'s serial, exactly as the certificate encodes it.
fn serial_tlv(cert: &Certificate) -> Vec<u8> {
    let mut out = vec![0x02];
    let len = cert.serial.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(&cert.serial);
    out
}

/// An unsigned OCSP request without a nonce for `cert`, issued by `issuer`,
/// with a SHA-1 CertID, or `None` when its serial number is too long for the
/// request types (more than 21 bytes).
pub(crate) fn try_build_request(cert: &Certificate, issuer: &Certificate) -> Option<Vec<u8>> {
    let serial_number = SerialNumber::<Rfc5280>::from_der(&serial_tlv(cert)).ok()?;
    let req_cert = CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: oids::SHA1,
            parameters: Some(Any::null()),
        },
        issuer_name_hash: OctetString::new(Sha1::digest(&issuer.subject.der).to_vec()).ok()?,
        issuer_key_hash: OctetString::new(issuer.spki.key_sha1().to_vec()).ok()?,
        serial_number,
    };
    let request = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request {
                req_cert,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };
    request.to_der().ok()
}

fn status_name(status: OcspResponseStatus) -> &'static str {
    match status {
        OcspResponseStatus::Successful => "successful",
        OcspResponseStatus::MalformedRequest => "malformedRequest",
        OcspResponseStatus::InternalError => "internalError",
        OcspResponseStatus::TryLater => "tryLater",
        OcspResponseStatus::SigRequired => "sigRequired",
        OcspResponseStatus::Unauthorized => "unauthorized",
    }
}

fn to_chrono(t: &OcspGeneralizedTime) -> Result<DateTime<Utc>, String> {
    let secs = i64::try_from(t.0.to_unix_duration().as_secs()).map_err(|_| unreadable())?;
    DateTime::from_timestamp(secs, 0).ok_or_else(unreadable)
}

fn unreadable() -> String {
    "The OCSP response can't be read.".to_string()
}

/// Whether `id` names `cert` of `issuer`, recomputed with its hash algorithm.
fn cert_id_matches(id: &CertId, cert: &Certificate, issuer: &Certificate) -> bool {
    let params_ok = id
        .hash_algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.is_null());
    let hash = |data: &[u8]| -> Option<Vec<u8>> {
        match id.hash_algorithm.oid {
            o if o == oids::SHA1 => Some(Sha1::digest(data).to_vec()),
            o if o == oids::SHA256 => Some(Sha256::digest(data).to_vec()),
            _ => None,
        }
    };
    let (Some(name_hash), Some(key_hash)) = (hash(&issuer.subject.der), hash(&issuer.spki.key))
    else {
        return false;
    };
    params_ok
        && id.issuer_name_hash.as_bytes() == name_hash.as_slice()
        && id.issuer_key_hash.as_bytes() == key_hash.as_slice()
        && id.serial_number.to_der().ok() == Some(serial_tlv(cert))
}

/// The signed parts of a BasicOCSPResponse, taken from the original bytes.
struct Signed<'a> {
    tbs: &'a [u8],
    alg: crate::alg::AlgorithmId,
    signature: &'a [u8],
    certs: Vec<&'a [u8]>,
}

fn read_basic(der: &[u8]) -> Result<Signed<'_>, crate::ParseError> {
    let mut outer = DerReader::new(der);
    let seq = outer.read_tag(0x30)?;
    outer.expect_end()?;
    let mut r = DerReader::sub(&seq);
    let tbs = r.read_tag(0x30)?;
    let alg = read_algorithm(&r.read_tag(0x30)?)?;
    let (unused, signature) = bit_string(&r.read_tag(0x03)?)?;
    if unused != 0 {
        return Err(crate::ParseError {
            what: "OCSP response",
            detail: "its signature has unused bits".into(),
        });
    }
    let mut certs = Vec::new();
    if let Some(wrapper) = r.read_optional(0xa0)? {
        let mut w = DerReader::sub(&wrapper);
        let list = w.read_tag(0x30)?;
        w.expect_end()?;
        let mut l = DerReader::sub(&list);
        while !l.is_empty() {
            certs.push(l.read_tag(0x30)?.raw);
        }
    }
    r.expect_end()?;
    Ok(Signed {
        tbs: tbs.raw,
        alg,
        signature,
        certs,
    })
}

fn verifies(signed: &Signed, signer: &Certificate) -> bool {
    sig::verify(
        &signed.alg,
        signed.tbs,
        signed.signature,
        &signer.spki,
        dsa_params(&signer.spki).as_ref(),
    ) == SigOutcome::Valid
}

/// A certificate in the response that `issuer` certified for OCSP signing,
/// current at `time`, whose key signed the response.
fn delegated_signer(
    signed: &Signed,
    issuer: &Certificate,
    time: DateTime<Utc>,
) -> Option<Certificate> {
    let issuer_dsa = dsa_params(&issuer.spki);
    signed
        .certs
        .iter()
        .take(MAX_RESPONDER_CERTS)
        .filter_map(|raw| Certificate::from_der(raw).ok())
        .find(|c| {
            c.issuer.matches(&issuer.subject)
                && c.tbs_signature_alg == c.signature_alg
                && sig::verify(
                    &c.signature_alg,
                    c.tbs(),
                    &c.signature,
                    &issuer.spki,
                    issuer_dsa.as_ref(),
                ) == SigOutcome::Valid
                && matches!(c.ext_key_usage(), Ok(Some(ekus)) if ekus.contains(&oids::EKU_OCSP_SIGNING))
                && c.not_before <= time
                && time <= c.not_after
                && verifies(signed, c)
        })
}

/// The answer about `cert` of `issuer` among `responses`. When several
/// answer about it, a revocation wins, then "unknown", so a response that
/// contradicts itself never reads as good (final review M2).
fn single_for<'a>(
    responses: &'a [SingleResponse],
    cert: &Certificate,
    issuer: &Certificate,
) -> Option<&'a SingleResponse> {
    responses
        .iter()
        .filter(|s| cert_id_matches(&s.cert_id, cert, issuer))
        .min_by_key(|s| match s.cert_status {
            CertStatus::Revoked(_) => 0,
            CertStatus::Unknown(_) => 1,
            CertStatus::Good(_) => 2,
        })
}

/// Checks an OCSPResponse about `cert`, issued by `issuer`, at `time`.
pub fn check_response(
    der: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
    time: DateTime<Utc>,
) -> Result<OcspAnswer, String> {
    let response = OcspResponse::from_der(der).map_err(|_| unreadable())?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(format!(
            "The responder answered {}.",
            status_name(response.response_status)
        ));
    }
    let bytes = response.response_bytes.ok_or_else(unreadable)?;
    if bytes.response_type != oids::OCSP_BASIC {
        return Err("The OCSP response isn't a basic OCSP response.".into());
    }
    let signed = read_basic(bytes.response.as_bytes()).map_err(|_| unreadable())?;
    if !verifies(&signed, issuer) && delegated_signer(&signed, issuer, time).is_none() {
        return Err(
            "The OCSP response isn't signed by the issuer or a responder it authorized.".into(),
        );
    }
    let data = ResponseData::from_der(signed.tbs).map_err(|_| unreadable())?;
    if data
        .response_extensions
        .iter()
        .flatten()
        .any(|e| e.critical)
    {
        return Err(
            "The OCSP response has a critical extension Rusty ASN.1 doesn't understand.".into(),
        );
    }
    let single = single_for(&data.responses, cert, issuer)
        .ok_or_else(|| "The OCSP response is about another certificate.".to_string())?;
    if single
        .single_extensions
        .iter()
        .flatten()
        .any(|e| e.critical)
    {
        return Err(
            "The OCSP response has a critical extension Rusty ASN.1 doesn't understand.".into(),
        );
    }
    let this_update = to_chrono(&single.this_update)?;
    let next_update = single.next_update.as_ref().map(to_chrono).transpose()?;
    let status = match &single.cert_status {
        CertStatus::Good(_) => OcspStatus::Good,
        CertStatus::Unknown(_) => OcspStatus::Unknown,
        CertStatus::Revoked(info) => OcspStatus::Revoked {
            time: to_chrono(&info.revocation_time)?,
            reason: info
                .revocation_reason
                .and_then(|r| RevocationReason::from_code(r as u8)),
        },
    };
    // A revocation at or before `time` counts whatever the answer's age
    // (ruling F-n, as for CRLs under T12-d): revoked certificates stay
    // revoked. Anything else, a revocation dated later included, speaks
    // only for the period the answer is current.
    let revoked_by_then =
        matches!(status, OcspStatus::Revoked { time: at, .. } if at <= time + CLOCK_SKEW);
    if !revoked_by_then && !is_current(this_update, next_update, time) {
        return Err("The OCSP response is out of date.".into());
    }
    Ok(OcspAnswer {
        status,
        this_update,
        next_update,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{fixture, fixture_path};

    fn cert(name: &str) -> Certificate {
        Certificate::from_der(&fixture(name)).unwrap()
    }

    fn raw(name: &str) -> Vec<u8> {
        std::fs::read(fixture_path(name)).unwrap()
    }

    /// [`check_response`]'s status alone.
    fn check_status(
        der: &[u8],
        cert: &Certificate,
        issuer: &Certificate,
        time: DateTime<Utc>,
    ) -> Result<OcspStatus, String> {
        check_response(der, cert, issuer, time).map(|a| a.status)
    }

    fn t(day: &str) -> DateTime<Utc> {
        format!("{day}T00:00:00Z").parse().unwrap()
    }

    #[test]
    fn ocsp_request_matches_openssl() {
        assert_eq!(
            try_build_request(&cert("leaf.pem"), &cert("int.pem")).unwrap(),
            raw("ocsp-req.der")
        );
    }

    #[test]
    fn ocsp_responses() {
        let t = t("2040-01-01");
        assert!(matches!(
            check_status(
                &raw("ocsp-good.der"),
                &cert("leaf.pem"),
                &cert("int.pem"),
                t
            ),
            Ok(OcspStatus::Good)
        ));
        assert!(matches!(
            check_status(
                &raw("ocsp-revoked.der"),
                &cert("leaf-revoked.pem"),
                &cert("int.pem"),
                t
            ),
            Ok(OcspStatus::Revoked { .. })
        ));
        assert!(matches!(
            check_status(
                &raw("ocsp-delegated.der"),
                &cert("leaf.pem"),
                &cert("int.pem"),
                t
            ),
            Ok(OcspStatus::Good)
        ));
        assert!(
            check_status(
                &raw("ocsp-good.der"),
                &cert("leaf-revoked.pem"),
                &cert("int.pem"),
                t
            )
            .is_err()
        );
    }

    #[test]
    fn ocsp_responses_that_dont_count() {
        let (leaf, int) = (cert("leaf.pem"), cert("int.pem"));
        let check = |der: &[u8], time| check_status(der, &leaf, &int, time);
        // Before thisUpdate (2026-12-19, from the clock when generated).
        assert_eq!(
            check(&raw("ocsp-good.der"), t("2026-06-01")).unwrap_err(),
            "The OCSP response is out of date."
        );
        // The delegated responder's certificate has expired; the issuer's own
        // signature still counts.
        assert_eq!(
            check(&raw("ocsp-delegated.der"), t("2046-01-01")).unwrap_err(),
            "The OCSP response isn't signed by the issuer or a responder it authorized."
        );
        assert!(matches!(
            check(&raw("ocsp-good.der"), t("2046-01-01")),
            Ok(OcspStatus::Good)
        ));
        // Checked against another issuer.
        assert!(
            check_status(
                &raw("ocsp-good.der"),
                &leaf,
                &cert("root.pem"),
                t("2040-01-01")
            )
            .is_err()
        );
        // A tampered signature (its last byte).
        let mut tampered = raw("ocsp-good.der");
        let response = OcspResponse::from_der(&tampered).unwrap();
        let inner = response.response_bytes.unwrap().response;
        let signature = read_basic(inner.as_bytes()).unwrap().signature.to_vec();
        let at = tampered
            .windows(signature.len())
            .position(|w| w == signature.as_slice())
            .unwrap();
        tampered[at + signature.len() - 1] ^= 1;
        assert_eq!(
            check(&tampered, t("2040-01-01")).unwrap_err(),
            "The OCSP response isn't signed by the issuer or a responder it authorized."
        );
        // An error status, and garbage.
        assert_eq!(
            check(&[0x30, 0x03, 0x0a, 0x01, 0x01], t("2040-01-01")).unwrap_err(),
            "The responder answered malformedRequest."
        );
        assert_eq!(
            check(b"<html>nope</html>", t("2040-01-01")).unwrap_err(),
            "The OCSP response can't be read."
        );
        let delegated = raw("ocsp-delegated.der");
        for i in 0..delegated.len() {
            assert!(
                check(&delegated[..i], t("2040-01-01")).is_err(),
                "prefix {i}"
            );
        }
    }

    #[test]
    fn revoked_details() {
        let r = check_status(
            &raw("ocsp-revoked.der"),
            &cert("leaf-revoked.pem"),
            &cert("int.pem"),
            t("2040-01-01"),
        );
        let Ok(OcspStatus::Revoked { time, reason }) = r else {
            panic!("{r:?}");
        };
        assert_eq!(time, t("2025-06-01"));
        assert_eq!(reason, Some(RevocationReason::KeyCompromise));
    }

    #[test]
    fn delegated_responders_that_dont_count() {
        // Each says Good for leaf.pem and is signed by its responder.
        for (fixture, why) in [
            ("ocsp-responder-noeku.der", "no OCSPSigning EKU"),
            (
                "ocsp-responder-otherkey.der",
                "not signed by the issuer's key",
            ),
            ("ocsp-responder-othername.der", "issued under another name"),
        ] {
            assert_eq!(
                check_status(
                    &raw(fixture),
                    &cert("leaf.pem"),
                    &cert("int.pem"),
                    t("2040-01-01")
                )
                .unwrap_err(),
                "The OCSP response isn't signed by the issuer or a responder it authorized.",
                "{why}"
            );
        }
    }

    #[test]
    fn an_answer_without_next_update_is_current_for_a_day() {
        // thisUpdate comes from the clock when the fixture was made
        // (2026-12-20), and there is no nextUpdate: years later it can't
        // show the certificate is good (final review I1).
        let (leaf, int) = (cert("leaf.pem"), cert("int.pem"));
        let der = raw("ocsp-good-no-next.der");
        assert_eq!(
            check_status(&der, &leaf, &int, t("2040-01-01")).unwrap_err(),
            "The OCSP response is out of date."
        );
        let answer = check_response(&der, &leaf, &int, t("2026-12-21")).unwrap();
        assert!(answer.next_update.is_none());
        let day_later = answer.this_update + Duration::hours(24);
        assert!(matches!(
            check_status(&der, &leaf, &int, day_later),
            Ok(OcspStatus::Good)
        ));
        assert!(check_status(&der, &leaf, &int, day_later + Duration::minutes(6)).is_err());
    }

    #[test]
    fn currency_rules() {
        let at = t("2026-06-01");
        let h = Duration::hours;
        // Within [thisUpdate, nextUpdate], with five minutes' skew each way.
        assert!(is_current(at - h(1), Some(at + h(1)), at));
        assert!(is_current(at + Duration::minutes(5), Some(at + h(1)), at));
        assert!(!is_current(at + Duration::minutes(6), Some(at + h(1)), at));
        assert!(is_current(at - h(2), Some(at - Duration::minutes(5)), at));
        assert!(!is_current(at - h(2), Some(at - Duration::minutes(6)), at));
        // No nextUpdate: a day from thisUpdate.
        assert!(is_current(at - h(24), None, at));
        assert!(!is_current(at - h(25), None, at));
    }

    /// The SingleResponses of a fixture response.
    fn singles(name: &str) -> Vec<SingleResponse> {
        let response = OcspResponse::from_der(&raw(name)).unwrap();
        let inner = response.response_bytes.unwrap().response;
        let signed = read_basic(inner.as_bytes()).unwrap();
        ResponseData::from_der(signed.tbs).unwrap().responses
    }

    #[test]
    fn a_response_that_contradicts_itself_is_never_good() {
        // Final review M2: two answers about the same certificate, good and
        // revoked, in either order.
        let (leaf, int) = (cert("leaf.pem"), cert("int.pem"));
        let good = singles("ocsp-good.der").remove(0);
        let mut revoked = good.clone();
        revoked.cert_status = singles("ocsp-revoked.der").remove(0).cert_status;
        let mut unknown = good.clone();
        unknown.cert_status = CertStatus::Unknown(der::asn1::Null);
        for responses in [
            vec![good.clone(), revoked.clone()],
            vec![revoked.clone(), good.clone()],
            vec![good.clone(), unknown.clone(), revoked.clone()],
        ] {
            let chosen = single_for(&responses, &leaf, &int).unwrap();
            assert!(matches!(chosen.cert_status, CertStatus::Revoked(_)));
        }
        let responses = [good.clone(), unknown];
        let chosen = single_for(&responses, &leaf, &int).unwrap();
        assert!(matches!(chosen.cert_status, CertStatus::Unknown(_)));
        let responses = [good];
        assert!(single_for(&responses, &cert("leaf-revoked.pem"), &int).is_none());
    }

    #[test]
    fn a_revocation_counts_whatever_the_answer_s_age() {
        // Fix-wave re-review N1: a revoked answer without nextUpdate (made
        // 2026-12-20, revoked since 2025-06-01) still counts days or years
        // later, and at a typed date before it was made; it is never
        // thrown away as out of date.
        let (leaf, int) = (cert("leaf-revoked.pem"), cert("int.pem"));
        let der = raw("ocsp-revoked-no-next.der");
        for at in ["2026-12-22", "2040-01-01", "2026-06-01"] {
            let r = check_status(&der, &leaf, &int, t(at));
            assert!(matches!(r, Ok(OcspStatus::Revoked { .. })), "{at}: {r:?}");
        }
        // Before the revocation, the answer says nothing about that time
        // unless it is current then, like a good one (N2); here it isn't.
        assert_eq!(
            check_status(&der, &leaf, &int, t("2025-01-01")).unwrap_err(),
            "The OCSP response is out of date."
        );
    }
}
