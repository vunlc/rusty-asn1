//! Fetching certificates, CRLs and OCSP answers over plain HTTP, only when
//! the user asks for it.
//!
//! Rusty ASN.1 has no TLS library, so `https://` is refused before any I/O.
//! Every body is capped at 16 MiB, redirects at 3, and one
//! [`validate_online`] call at [`MAX_ROUNDS`] rounds and [`MAX_FETCHES`]
//! requests. Whatever a server sends is only evidence: certificates still
//! have to chain, CRLs and OCSP answers still have to verify.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asn1_core::input::MAX_INPUT_BYTES;

use crate::cert::Certificate;
use crate::crl::Crl;
use crate::ext::{AccessMethod, GeneralName};
use crate::name::sanitize_text;
use crate::ocsp::{self, OcspStatus};
use crate::source::extract_input;
use crate::store::CertPool;
use crate::validate::{
    CertReport, CheckKind, OcspEvidence, RevocationMode, Status, ValidationInput, ValidationResult,
    validate,
};

/// Why a fetch failed. URLs and details are shown escaped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error(
        "{} can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it.",
        sanitize_text(.0)
    )]
    HttpsUnsupported(String),
    #[error("{} isn't an http:// address, so it can't be fetched.", sanitize_text(.0))]
    UnsupportedScheme(String),
    #[error("The response is larger than 16 MiB.")]
    TooLarge,
    #[error("The server answered {0}.")]
    Http(u16),
    #[error("Couldn't connect: {}.", sanitize_text(.0))]
    Network(String),
}

/// Where fetched bytes come from. Tests use [`MapFetcher`].
pub trait Fetcher: Send + Sync {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError>;
    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>, FetchError>;
}

/// Validation rounds in one [`validate_online`] call, each followed by fetching.
pub const MAX_ROUNDS: usize = 3;

/// Requests in one [`validate_online`] call, refused ones included.
pub const MAX_FETCHES: usize = 24;

/// URLs of one kind (caIssuers, CRL or OCSP) taken from one certificate.
const MAX_URLS_PER_CERT: usize = 4;

const MAX_REDIRECTS: u32 = 3;

/// The source label of fetched certificates.
pub const FETCHED_LABEL: &str = "fetched";

fn has_scheme(url: &str, scheme: &str) -> bool {
    url.get(..scheme.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
}

/// `Ok` only for `http://` URLs (any case). `https://` is refused, not tried.
pub fn check_url(url: &str) -> Result<(), FetchError> {
    if has_scheme(url, "https://") {
        Err(FetchError::HttpsUnsupported(url.to_string()))
    } else if has_scheme(url, "http://") {
        Ok(())
    } else {
        Err(FetchError::UnsupportedScheme(url.to_string()))
    }
}

/// Plain HTTP with a global timeout, at most 3 redirects and 16 MiB bodies.
pub struct HttpFetcher {
    pub timeout: Duration,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        HttpFetcher {
            timeout: Duration::from_secs(15),
        }
    }
}

impl HttpFetcher {
    fn agent(&self) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .max_redirects(MAX_REDIRECTS)
            .http_status_as_error(false)
            .build()
            .into()
    }

    fn read(
        &self,
        response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Vec<u8>, FetchError> {
        let mut response = response.map_err(|e| self.error(e))?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(FetchError::Http(status));
        }
        response
            .body_mut()
            .with_config()
            .limit(MAX_INPUT_BYTES as u64)
            .read_to_vec()
            .map_err(|e| self.error(e))
    }

    fn error(&self, e: ureq::Error) -> FetchError {
        let detail = match e {
            ureq::Error::BodyExceedsLimit(_) => return FetchError::TooLarge,
            ureq::Error::StatusCode(code) => return FetchError::Http(code),
            ureq::Error::Timeout(_) => format!(
                "the server didn't answer in {} seconds",
                self.timeout.as_secs()
            ),
            ureq::Error::HostNotFound => "the server's name wasn't found".to_string(),
            ureq::Error::ConnectionFailed => "the connection failed".to_string(),
            ureq::Error::TooManyRedirects => {
                format!("it was redirected more than {MAX_REDIRECTS} times")
            }
            other => other.to_string().trim_end_matches('.').to_string(),
        };
        FetchError::Network(detail)
    }
}

impl Fetcher for HttpFetcher {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        check_url(url)?;
        self.read(self.agent().get(url).call())
    }

    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>, FetchError> {
        check_url(url)?;
        self.read(
            self.agent()
                .post(url)
                .header("Content-Type", content_type)
                .send(body),
        )
    }
}

/// Answers from maps; a missing URL is a 404. Every call is logged in `requests`.
#[derive(Default)]
pub struct MapFetcher {
    pub get: HashMap<String, Vec<u8>>,
    pub post: HashMap<String, Vec<u8>>,
    pub requests: Mutex<Vec<String>>,
}

impl MapFetcher {
    fn answer(&self, map: &HashMap<String, Vec<u8>>, url: &str) -> Result<Vec<u8>, FetchError> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(url.to_string());
        map.get(url).cloned().ok_or(FetchError::Http(404))
    }
}

impl Fetcher for MapFetcher {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        self.answer(&self.get, url)
    }

    fn post(&self, url: &str, _content_type: &str, _body: &[u8]) -> Result<Vec<u8>, FetchError> {
        self.answer(&self.post, url)
    }
}

/// Refuses every request.
pub struct OfflineFetcher;

impl Fetcher for OfflineFetcher {
    fn get(&self, _url: &str) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Network("network access is turned off".into()))
    }

    fn post(&self, url: &str, _content_type: &str, _body: &[u8]) -> Result<Vec<u8>, FetchError> {
        self.get(url)
    }
}

/// One fetch: the URL (escaped) and what came of it.
#[derive(Debug, Clone)]
pub struct FetchLogEntry {
    pub url: String,
    pub outcome: Result<String, String>,
}

/// Everything fetched so far, kept between "Fetch online…" runs.
#[derive(Debug, Clone, Default)]
pub struct Fetched {
    pub certs: Vec<Arc<Certificate>>,
    pub crls: Vec<Arc<Crl>>,
    pub ocsp: Vec<OcspEvidence>,
    pub log: Vec<FetchLogEntry>,
}

impl Fetched {
    /// How many requests were tried, including ones refused before any I/O.
    pub fn requests(&self) -> usize {
        self.log.len()
    }
}

const NOT_CERTIFICATES: &str = "The response has no certificates in it.";
const NOT_A_CRL: &str = "The response isn't a CRL.";

/// One [`validate_online`] call: what has been fetched and what may still be.
struct Session<'a> {
    fetcher: &'a dyn Fetcher,
    out: Fetched,
    /// Escaped URLs already fetched for certificates or CRLs.
    tried: HashSet<String>,
    budget: usize,
}

impl<'a> Session<'a> {
    fn new(fetcher: &'a dyn Fetcher, already: &Fetched) -> Self {
        Session {
            fetcher,
            out: already.clone(),
            tried: already.log.iter().map(|e| e.url.clone()).collect(),
            budget: MAX_FETCHES,
        }
    }

    fn spend(&mut self) -> bool {
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        true
    }

    /// GETs `url` unless it was tried before or the budget is spent.
    fn get(&mut self, url: &str) -> Option<(String, Result<Vec<u8>, String>)> {
        let shown = sanitize_text(url);
        if self.tried.contains(&shown) || !self.spend() {
            return None;
        }
        self.tried.insert(shown.clone());
        let body = check_url(url)
            .and_then(|()| self.fetcher.get(url))
            .map_err(|e| e.to_string());
        Some((shown, body))
    }

    fn fetch_ca_issuers(&mut self, url: &str) {
        let Some((shown, body)) = self.get(url) else {
            return;
        };
        let outcome = body.and_then(|bytes| {
            let certs: Vec<_> = extract_input(&bytes)
                .map_err(|_| NOT_CERTIFICATES.to_string())?
                .certificates()
                .cloned()
                .collect();
            match certs.len() {
                0 => Err(NOT_CERTIFICATES.to_string()),
                n => {
                    self.out.certs.extend(certs);
                    Ok(if n == 1 {
                        "Got 1 certificate".to_string()
                    } else {
                        format!("Got {n} certificates")
                    })
                }
            }
        });
        self.out.log.push(FetchLogEntry {
            url: shown,
            outcome,
        });
    }

    fn fetch_crl(&mut self, url: &str) {
        let Some((shown, body)) = self.get(url) else {
            return;
        };
        let outcome = body.and_then(|bytes| {
            let crls: Vec<_> = extract_input(&bytes)
                .map_err(|_| NOT_A_CRL.to_string())?
                .crls()
                .cloned()
                .collect();
            let text = match crls.as_slice() {
                [] => return Err(NOT_A_CRL.to_string()),
                [crl] => {
                    let issuer = crl
                        .issuer
                        .common_name()
                        .map_or_else(|| crl.issuer.display(), |cn| sanitize_text(&cn));
                    format!("Got a CRL from {issuer}")
                }
                many => format!("Got {} CRLs", many.len()),
            };
            self.out.crls.extend(crls);
            Ok(text)
        });
        self.out.log.push(FetchLogEntry {
            url: shown,
            outcome,
        });
    }

    /// Asks the responder at `url` about `cert`, issued by `issuer`, unless it
    /// has already answered about this pair.
    fn fetch_ocsp(
        &mut self,
        url: &str,
        cert: &Certificate,
        issuer: &Certificate,
        time: chrono::DateTime<chrono::Utc>,
    ) {
        let cert_sha256 = cert.fingerprint_sha256();
        let issuer_spki_sha256 = issuer.spki.sha256();
        let asked = self.out.ocsp.iter().any(|e| {
            e.url == url
                && e.cert_sha256 == cert_sha256
                && e.issuer_spki_sha256 == issuer_spki_sha256
        });
        if asked || !self.spend() {
            return;
        }
        let outcome = ocsp::try_build_request(cert, issuer)
            .ok_or_else(|| {
                "This certificate's serial number is too long for an OCSP request.".to_string()
            })
            .and_then(|request| {
                check_url(url)
                    .and_then(|()| self.fetcher.post(url, "application/ocsp-request", &request))
                    .map_err(|e| e.to_string())
            })
            .and_then(|body| ocsp::check_response(&body, cert, issuer, time));
        self.out.log.push(FetchLogEntry {
            url: sanitize_text(url),
            outcome: match &outcome {
                Ok(OcspStatus::Good) => Ok("OCSP: good".to_string()),
                Ok(OcspStatus::Revoked { .. }) => Ok("OCSP: revoked".to_string()),
                Ok(OcspStatus::Unknown) => Ok("OCSP: unknown".to_string()),
                Err(e) => Err(e.clone()),
            },
        });
        self.out.ocsp.push(OcspEvidence {
            url: url.to_string(),
            cert_sha256,
            issuer_spki_sha256,
            outcome,
        });
    }

    /// Fetches what `result` lacks. Returns whether anything was tried.
    fn fetch_round(&mut self, result: &ValidationResult, input: &ValidationInput) -> bool {
        let before = self.budget;
        if !result.anchored
            && let Some(top) = result.certs.last()
        {
            let urls = access_urls(&top.cert, &AccessMethod::CaIssuers)
                .into_iter()
                .filter(|u| has_scheme(u, "http://") || has_scheme(u, "https://"))
                .take(MAX_URLS_PER_CERT);
            for url in urls {
                self.fetch_ca_issuers(&url);
            }
        }
        if input.revocation != RevocationMode::Off {
            for (i, report) in result.certs.iter().enumerate() {
                if report.is_anchor || !lacks_revocation_evidence(report) {
                    continue;
                }
                let cert = &report.cert;
                for url in crl_urls(cert) {
                    self.fetch_crl(&url);
                }
                if let Some(issuer) = result.certs.get(i + 1) {
                    let urls = access_urls(cert, &AccessMethod::Ocsp);
                    for url in urls.into_iter().take(MAX_URLS_PER_CERT) {
                        self.fetch_ocsp(&url, cert, &issuer.cert, input.time);
                    }
                }
            }
        }
        self.budget != before
    }
}

/// The URIs of `cert`'s AIA entries with `method`.
fn access_urls(cert: &Certificate, method: &AccessMethod) -> Vec<String> {
    let Ok(Some(entries)) = cert.authority_info_access() else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|a| &a.method == method)
        .filter_map(|a| match a.location {
            GeneralName::Uri(u) => Some(u),
            _ => None,
        })
        .collect()
}

/// The fullName URIs of `cert`'s CRL distribution points, unless a point
/// names a CRL issuer or reasons (CRLs Rusty ASN.1 can't use anyway).
fn crl_urls(cert: &Certificate) -> Vec<String> {
    let Ok(Some(points)) = cert.crl_distribution_points() else {
        return Vec::new();
    };
    if points.iter().any(|p| p.has_crl_issuer || p.has_reasons) {
        return Vec::new();
    }
    points
        .into_iter()
        .flat_map(|p| p.urls)
        .take(MAX_URLS_PER_CERT)
        .collect()
}

/// Whether the revocation check wasn't done, or failed only for want of a CRL.
fn lacks_revocation_evidence(report: &CertReport) -> bool {
    report.checks.iter().any(|c| {
        c.kind == CheckKind::Revocation
            && (c.status == Status::NotChecked
                || (c.status == Status::Fail && c.explanation.starts_with("No CRL")))
    })
}

/// Validates `input` with everything in `fetched` added.
fn validate_with(input: &ValidationInput, fetched: &Fetched) -> ValidationResult {
    let pool = CertPool::new(FETCHED_LABEL, fetched.certs.clone());
    let mut sources = input.sources.clone();
    sources.push(&pool);
    validate(&ValidationInput {
        target: input.target.clone(),
        anchors: input.anchors,
        sources,
        crls: input.crls.iter().chain(&fetched.crls).cloned().collect(),
        ocsp: input.ocsp.iter().chain(&fetched.ocsp).cloned().collect(),
        time: input.time,
        purpose: input.purpose,
        hostname: input.hostname.clone(),
        revocation: input.revocation,
        policy: input.policy.clone(),
    })
}

/// Validates, fetches missing issuers (AIA caIssuers), CRLs and OCSP answers,
/// and validates again, for up to [`MAX_ROUNDS`] rounds or until a round has
/// nothing new to fetch. Returns the final result and everything fetched,
/// `already` included. URLs in `already.log` aren't fetched again.
pub fn validate_online(
    input: &ValidationInput,
    fetcher: &dyn Fetcher,
    already: &Fetched,
) -> (ValidationResult, Fetched) {
    let mut session = Session::new(fetcher, already);
    let mut rounds = 0;
    loop {
        let result = validate_with(input, &session.out);
        if rounds == MAX_ROUNDS || !session.fetch_round(&result, input) {
            return (result, session.out);
        }
        rounds += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use chrono::{DateTime, Utc};

    use super::*;
    use crate::store::{CertPool, TrustAnchors};
    use crate::test_util::{fixture, fixture_path};
    use crate::validate::{CertBadge, CheckKind, PolicyInput, Purpose, RevocationMode, Verdict};

    fn cert(name: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(name)).unwrap())
    }

    fn raw(name: &str) -> Vec<u8> {
        std::fs::read(fixture_path(name)).unwrap()
    }

    fn t(day: &str) -> DateTime<Utc> {
        format!("{day}T00:00:00Z").parse().unwrap()
    }

    fn expl(r: &ValidationResult, i: usize, kind: CheckKind) -> String {
        r.certs[i]
            .checks
            .iter()
            .find(|c| c.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} check on certificate {i}"))
            .explanation
            .clone()
    }

    const CA_URL: &str = "http://ca.example.test/int.cer";
    const OCSP_URL: &str = "http://ocsp.example.test";

    fn map(get: &[(&str, Vec<u8>)], post: &[(&str, Vec<u8>)]) -> MapFetcher {
        MapFetcher {
            get: get
                .iter()
                .map(|(u, b)| (u.to_string(), b.clone()))
                .collect(),
            post: post
                .iter()
                .map(|(u, b)| (u.to_string(), b.clone()))
                .collect(),
            requests: Default::default(),
        }
    }

    fn input<'a>(
        target: &str,
        anchors: &'a TrustAnchors,
        sources: Vec<&'a dyn crate::store::CertSource>,
    ) -> ValidationInput<'a> {
        ValidationInput {
            target: cert(target),
            anchors,
            sources,
            crls: Vec::new(),
            ocsp: Vec::new(),
            time: t("2040-01-01"),
            purpose: Purpose::Any,
            hostname: None,
            revocation: RevocationMode::BestEffort,
            policy: PolicyInput::default(),
        }
    }

    fn root_anchors() -> TrustAnchors {
        TrustAnchors::new("Test anchors", vec![cert("root.pem")])
    }

    #[test]
    fn https_is_rejected_before_any_io() {
        let start = std::time::Instant::now();
        assert!(matches!(
            HttpFetcher::default().get("https://192.0.2.1/x.crl"),
            Err(FetchError::HttpsUnsupported(_))
        ));
        assert!(matches!(
            HttpFetcher::default().post("HTTPS://192.0.2.1/", "application/ocsp-request", b""),
            Err(FetchError::HttpsUnsupported(_))
        ));
        assert!(matches!(
            check_url("ldap://x"),
            Err(FetchError::UnsupportedScheme(_))
        ));
        assert_eq!(check_url("HTTP://Example.test/a"), Ok(()));
        assert!(start.elapsed() < Duration::from_millis(100));
        assert_eq!(
            check_url("https://x.test/a").unwrap_err().to_string(),
            "https://x.test/a can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it."
        );
        // A URL is shown escaped.
        assert_eq!(
            check_url("ftp://x\n").unwrap_err().to_string(),
            "ftp://x\\0A isn't an http:// address, so it can't be fetched."
        );
    }

    /// A one-request-per-connection HTTP server on 127.0.0.1 for the tests.
    fn serve() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || answer(stream, addr.port()));
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    fn answer(mut s: TcpStream, port: u16) {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).unwrap_or(0) == 0 {
                return;
            }
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf).to_string();
        let path = head.split(' ').nth(1).unwrap_or("").to_string();
        let length = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        let _ = s.read_exact(&mut body);
        let reply = |s: &mut TcpStream, status: &str, extra: &str, body: &[u8]| {
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                body.len()
            );
            let _ = s.write_all(body);
        };
        match path.as_str() {
            "/small" => reply(&mut s, "200 OK", "", b"abc"),
            "/big" => {
                let size = 17 * 1024 * 1024;
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                );
                let chunk = vec![b'x'; 64 * 1024];
                for _ in 0..size / chunk.len() {
                    if s.write_all(&chunk).is_err() {
                        return;
                    }
                }
            }
            "/echo" => reply(&mut s, "200 OK", "", &body),
            "/loop" => reply(
                &mut s,
                "302 Found",
                &format!("Location: http://127.0.0.1:{port}/loop\r\n"),
                b"",
            ),
            "/to-small" => reply(
                &mut s,
                "302 Found",
                &format!("Location: http://127.0.0.1:{port}/small\r\n"),
                b"",
            ),
            _ => reply(&mut s, "404 Not Found", "", b"no"),
        }
    }

    #[test]
    fn http_fetcher_get_and_caps_body_at_16_mib() {
        let base = serve();
        let f = HttpFetcher::default();
        assert_eq!(f.get(&format!("{base}/small")), Ok(b"abc".to_vec()));
        assert_eq!(f.get(&format!("{base}/big")), Err(FetchError::TooLarge));
        assert_eq!(
            f.get(&format!("{base}/missing")),
            Err(FetchError::Http(404))
        );
        assert_eq!(
            f.post(&format!("{base}/echo"), "application/ocsp-request", b"req"),
            Ok(b"req".to_vec())
        );
        // Redirects are followed, but only a few times.
        assert_eq!(f.get(&format!("{base}/to-small")), Ok(b"abc".to_vec()));
        assert!(matches!(
            f.get(&format!("{base}/loop")),
            Err(FetchError::Network(_))
        ));
    }

    #[test]
    fn map_and_offline_fetchers() {
        let f = map(&[("http://a.test/x", b"x".to_vec())], &[]);
        assert_eq!(f.get("http://a.test/x"), Ok(b"x".to_vec()));
        assert_eq!(f.get("http://a.test/y"), Err(FetchError::Http(404)));
        assert_eq!(
            f.post("http://a.test/x", "t", b""),
            Err(FetchError::Http(404))
        );
        assert_eq!(f.requests.lock().unwrap().len(), 3);
        assert_eq!(
            OfflineFetcher.get("http://a.test/x"),
            Err(FetchError::Network("network access is turned off".into()))
        );
        assert_eq!(
            OfflineFetcher
                .post("http://a.test/x", "t", b"")
                .unwrap_err()
                .to_string(),
            "Couldn't connect: network access is turned off."
        );
    }

    #[test]
    fn fetches_missing_issuer_and_ocsp() {
        let f = map(
            &[(CA_URL, raw("int.pem"))],
            &[(OCSP_URL, raw("ocsp-good.der"))],
        );
        let anchors = root_anchors();
        let input = input("leaf.pem", &anchors, Vec::new());
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Valid);
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not revoked according to the OCSP responder at http://ocsp.example.test."
        );
        assert_eq!(r.certs[1].source, "fetched");
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == CA_URL && e.outcome == Ok("Got 1 certificate".to_string()))
        );
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == OCSP_URL && e.outcome == Ok("OCSP: good".to_string()))
        );
        // The CRLs aren't there; that is logged, not fatal.
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == "http://crl.example.test/int.crl"
                    && e.outcome == Err("The server answered 404.".to_string()))
        );
        assert_eq!(fetched.certs.len(), 1);
        assert_eq!(fetched.ocsp.len(), 1);
        assert_eq!(fetched.requests(), fetched.log.len());

        // Nothing is fetched twice: a second run with what was fetched asks for nothing.
        let again = map(&[], &[]);
        let (r2, fetched2) = validate_online(&input, &again, &fetched);
        assert_eq!(r2.verdict, Verdict::Valid);
        assert!(again.requests.lock().unwrap().is_empty());
        assert_eq!(fetched2.log.len(), fetched.log.len());
    }

    #[test]
    fn fetched_crl_and_ocsp_revocations() {
        // A CRL fetched from the leaf's distribution point.
        let f = map(
            &[
                (CA_URL, raw("int.pem")),
                ("http://crl.example.test/int.crl", raw("int.crl")),
            ],
            &[],
        );
        let anchors = root_anchors();
        let input_r = input("leaf-revoked.pem", &anchors, Vec::new());
        let (r, fetched) = validate_online(&input_r, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == "http://crl.example.test/int.crl"
                    && e.outcome == Ok("Got a CRL from Rusty Test Issuing CA".into()))
        );

        // An OCSP answer that says revoked.
        let f = map(
            &[(CA_URL, raw("int.pem"))],
            &[(OCSP_URL, raw("ocsp-revoked.der"))],
        );
        let (r, fetched) = validate_online(&input_r, &f, &Fetched::default());
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == OCSP_URL && e.outcome == Ok("OCSP: revoked".to_string()))
        );
    }

    #[test]
    fn ocsp_answer_for_another_certificate_is_never_good() {
        // The responder answers about leaf-revoked when asked about leaf.
        let f = map(
            &[(CA_URL, raw("int.pem"))],
            &[(OCSP_URL, raw("ocsp-revoked.der"))],
        );
        let anchors = root_anchors();
        let mut input = input("leaf.pem", &anchors, Vec::new());
        input.revocation = RevocationMode::Require;
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Invalid);
        assert_ne!(r.certs[0].badge(), CertBadge::Revoked);
        let entry = fetched.log.iter().find(|e| e.url == OCSP_URL).unwrap();
        assert!(entry.outcome.is_err(), "{entry:?}");
        assert!(
            expl(&r, 0, CheckKind::Revocation).starts_with("No CRL from Rusty Test Issuing CA")
        );
    }

    #[test]
    fn garbage_ca_issuer_is_logged_not_fatal() {
        let f = map(&[(CA_URL, b"<html>nope</html>".to_vec())], &[]);
        let anchors = root_anchors();
        let input = input("leaf.pem", &anchors, Vec::new());
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Invalid);
        assert!(!r.anchored);
        let entry = fetched.log.iter().find(|e| e.url == CA_URL).unwrap();
        assert!(entry.outcome.is_err(), "{entry:?}");
        assert!(fetched.certs.is_empty());
    }

    #[test]
    fn nothing_is_fetched_when_the_path_is_complete_and_revocation_off() {
        let f = map(&[], &[]);
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input("leaf.pem", &anchors, vec![&pool]);
        input.revocation = RevocationMode::Off;
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Valid);
        assert!(f.requests.lock().unwrap().is_empty());
        assert!(fetched.log.is_empty());
    }

    #[test]
    fn log_entries_escape_urls() {
        let f = map(&[], &[]);
        let mut session = Session::new(&f, &Fetched::default());
        session.fetch_ca_issuers("https://evil.test/\nOK");
        let log = &session.out.log;
        assert_eq!(log[0].url, "https://evil.test/\\0AOK");
        assert_eq!(
            log[0].outcome,
            Err("https://evil.test/\\0AOK can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it.".to_string())
        );
        // No I/O for an https:// address.
        assert!(f.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn requests_per_call_are_capped() {
        let f = map(&[], &[]);
        let mut session = Session::new(&f, &Fetched::default());
        for i in 0..MAX_FETCHES + 10 {
            session.fetch_ca_issuers(&format!("http://ca.example.test/{i}.cer"));
        }
        assert_eq!(f.requests.lock().unwrap().len(), MAX_FETCHES);
        assert_eq!(session.out.requests(), MAX_FETCHES);
        // The same URL is never asked for twice.
        let f = map(&[], &[]);
        let mut session = Session::new(&f, &Fetched::default());
        session.fetch_ca_issuers(CA_URL);
        session.fetch_ca_issuers(CA_URL);
        assert_eq!(f.requests.lock().unwrap().len(), 1);
    }
}
