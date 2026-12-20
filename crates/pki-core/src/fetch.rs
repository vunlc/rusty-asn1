//! Fetching certificates, CRLs and OCSP answers over plain HTTP, only when
//! the user asks for it.
//!
//! Rusty ASN.1 has no TLS library, so `https://` is refused before any I/O,
//! and so are hosts on this computer or a link-local network (every redirect
//! hop is checked again). Every body is capped at 16 MiB, redirects at 3,
//! and one [`validate_online`] call at [`MAX_ROUNDS`] rounds and
//! [`MAX_FETCHES`] requests. Whatever a server sends is only evidence:
//! certificates still have to chain, CRLs and OCSP answers still have to
//! verify.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
    #[error(
        "{} points to this computer or a link-local address, so Rusty ASN.1 won't fetch it.",
        sanitize_text(.0)
    )]
    LocalAddress(String),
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

    /// Whether calls go out to the network. [`OfflineFetcher`] says no, so
    /// its refusals don't count as requests.
    fn sends_requests(&self) -> bool {
        true
    }
}

/// Validation rounds in one [`validate_online`] call, each followed by fetching.
pub const MAX_ROUNDS: usize = 3;

/// Requests sent in one [`validate_online`] call.
pub const MAX_FETCHES: usize = 24;

/// URLs of one kind (caIssuers, CRL or OCSP) taken from one certificate.
const MAX_URLS_PER_CERT: usize = 4;

/// Certificates taken from one caIssuers response; the rest are ignored.
pub const MAX_CERTS_PER_RESPONSE: usize = 64;

const MAX_REDIRECTS: u32 = 3;

/// The source label of fetched certificates.
pub const FETCHED_LABEL: &str = "fetched";

fn has_scheme(url: &str, scheme: &str) -> bool {
    url.get(..scheme.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
}

/// Whether `url` is http:// or https://, the schemes worth logging.
fn is_web_url(url: &str) -> bool {
    has_scheme(url, "http://") || has_scheme(url, "https://")
}

/// The host of an `http://` URL: without user info or port, IPv6 without
/// brackets or zone, lower case, without a trailing dot.
fn host_of(url: &str) -> String {
    let rest = &url["http://".len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']')
            .next()
            .unwrap_or("")
            .split('%')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// One part of a numeric IPv4 host, as `inet_aton` reads it: `0x` hex,
/// leading-zero octal, or decimal.
fn ipv4_part(part: &str) -> Option<u64> {
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        return u64::from_str_radix(&part[1..], 8).ok();
    }
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// A host written as an IPv4 address in any spelling resolvers accept
/// (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`).
fn numeric_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<u64> = host.split('.').map(ipv4_part).collect::<Option<_>>()?;
    let (last, head) = parts.split_last()?;
    if head.len() > 3 || head.iter().any(|&p| p > 0xff) {
        return None;
    }
    let last_bits = 8 * (4 - head.len() as u32);
    if last_bits < 64 && *last >= 1u64 << last_bits {
        return None;
    }
    let value = head
        .iter()
        .enumerate()
        .fold(*last, |acc, (i, &p)| acc | (p << (24 - 8 * i as u32)));
    u32::try_from(value).ok().map(Ipv4Addr::from)
}

fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 127 || a == 0 || (a == 169 && b == 254)
}

fn is_local_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (s[0] & 0xffc0) == 0xfe80
        || ip.to_ipv4_mapped().is_some_and(is_local_ipv4)
        // IPv4-compatible (::a.b.c.d).
        || (s[..6] == [0; 6] && is_local_ipv4(Ipv4Addr::from(ip.to_bits() as u32)))
}

/// Whether `host` is this computer (localhost, loopback, unspecified) or a
/// link-local address. Private LAN addresses are allowed.
fn is_local_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return is_local_ipv6(v6);
    }
    numeric_ipv4(host).is_some_and(is_local_ipv4)
}

/// `Ok` only for `http://` URLs (any case) whose host isn't this computer
/// or link-local. `https://` is refused, not tried. Host names are checked
/// as written here; [`HttpFetcher`] also drops local addresses they resolve to.
pub fn check_url(url: &str) -> Result<(), FetchError> {
    if has_scheme(url, "https://") {
        Err(FetchError::HttpsUnsupported(url.to_string()))
    } else if !has_scheme(url, "http://") {
        Err(FetchError::UnsupportedScheme(url.to_string()))
    } else if is_local_host(&host_of(url)) {
        Err(FetchError::LocalAddress(url.to_string()))
    } else {
        Ok(())
    }
}

/// The addresses in `addrs` that aren't this computer (loopback,
/// unspecified) or link-local, IPv4-mapped IPv6 included. Private LAN
/// addresses stay.
pub(crate) fn remote_addresses(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|a| match a.ip() {
            IpAddr::V4(v4) => !is_local_ipv4(v4),
            IpAddr::V6(v6) => !is_local_ipv6(v6),
        })
        .collect()
}

/// Every address a host name resolved to was local.
#[derive(Debug)]
struct OnlyLocalAddresses;

impl std::fmt::Display for OnlyLocalAddresses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the host resolves only to local addresses")
    }
}

impl std::error::Error for OnlyLocalAddresses {}

/// ureq's resolver with local addresses dropped (see [`remote_addresses`]).
/// ureq connects only to what this returns, so a name that resolves to a
/// local address, or is rebound to one, is never connected to; that holds
/// for every redirect hop.
#[derive(Debug)]
struct RemoteOnlyResolver;

impl ureq::unversioned::resolver::Resolver for RemoteOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let all = ureq::unversioned::resolver::DefaultResolver::default()
            .resolve(uri, config, timeout)?;
        let kept = remote_addresses(all.iter().copied());
        // Tests talk to listeners on 127.0.0.1 only.
        #[cfg(test)]
        let kept = if kept.is_empty() {
            all.iter()
                .copied()
                .filter(|a| a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
                .collect()
        } else {
            kept
        };
        if kept.is_empty() {
            return Err(ureq::Error::Other(Box::new(OnlyLocalAddresses)));
        }
        let mut out = self.empty();
        for addr in kept {
            out.push(addr);
        }
        Ok(out)
    }
}

/// Where a redirect from `base` to `location` goes.
fn resolve_location(base: &str, location: &str) -> String {
    let scheme_end = location.find("://");
    if scheme_end.is_some_and(|i| {
        i > 0
            && location[..i]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    }) {
        return location.to_string();
    }
    if let Some(rest) = location.strip_prefix("//") {
        return format!("http://{rest}");
    }
    let after_scheme = &base["http://".len()..];
    let authority_len = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let origin = &base[.."http://".len() + authority_len];
    if location.starts_with('/') {
        return format!("{origin}{location}");
    }
    let path = &after_scheme[authority_len..];
    let path = path.split(['?', '#']).next().unwrap_or("");
    let dir = path.rfind('/').map_or("/", |i| &path[..=i]);
    format!("{origin}{dir}{location}")
}

/// Plain HTTP with a global timeout, at most 3 redirects (GET only, each hop
/// checked with [`check_url`]) and 16 MiB bodies.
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

/// Tests talk to listeners on 127.0.0.1 only.
#[cfg(test)]
fn check_hop(url: &str) -> Result<(), FetchError> {
    match check_url(url) {
        Err(FetchError::LocalAddress(_)) if host_of(url) == "127.0.0.1" => Ok(()),
        other => other,
    }
}

#[cfg(not(test))]
fn check_hop(url: &str) -> Result<(), FetchError> {
    check_url(url)
}

impl HttpFetcher {
    /// Connects directly (no proxy), so the addresses checked by
    /// [`RemoteOnlyResolver`] are the ones connected to.
    fn agent(&self) -> ureq::Agent {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .build();
        ureq::Agent::with_parts(
            config,
            ureq::unversioned::transport::DefaultConnector::new(),
            RemoteOnlyResolver,
        )
    }

    fn timed_out(&self) -> FetchError {
        FetchError::Network(format!(
            "the server didn't answer in {} seconds",
            self.timeout.as_secs()
        ))
    }

    fn read(
        &self,
        mut response: ureq::http::Response<ureq::Body>,
        url: &str,
    ) -> Result<Vec<u8>, FetchError> {
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(FetchError::Http(status));
        }
        response
            .body_mut()
            .with_config()
            .limit(MAX_INPUT_BYTES as u64)
            .read_to_vec()
            .map_err(|e| self.error(e, url))
    }

    fn error(&self, e: ureq::Error, url: &str) -> FetchError {
        let detail = match e {
            ureq::Error::BodyExceedsLimit(_) => return FetchError::TooLarge,
            ureq::Error::StatusCode(code) => return FetchError::Http(code),
            ureq::Error::TlsRequired => return FetchError::HttpsUnsupported(url.to_string()),
            ureq::Error::Other(e) if e.is::<OnlyLocalAddresses>() => {
                return FetchError::LocalAddress(url.to_string());
            }
            ureq::Error::Timeout(_) => return self.timed_out(),
            ureq::Error::HostNotFound => "the server's name wasn't found".to_string(),
            ureq::Error::ConnectionFailed => "the connection failed".to_string(),
            other => other.to_string().trim_end_matches('.').to_string(),
        };
        FetchError::Network(detail)
    }
}

impl Fetcher for HttpFetcher {
    /// Follows up to 3 redirects itself, checking every hop, all within
    /// one timeout.
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let deadline = Instant::now() + self.timeout;
        let agent = self.agent();
        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            check_hop(&url)?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(self.timed_out());
            }
            let response = agent
                .get(&url)
                .config()
                .timeout_global(Some(remaining))
                .build()
                .call()
                .map_err(|e| self.error(e, &url))?;
            let status = response.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return self.read(response, &url);
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or(FetchError::Http(status))?;
            url = resolve_location(&url, location);
        }
        Err(FetchError::Network(format!(
            "it was redirected more than {MAX_REDIRECTS} times"
        )))
    }

    /// Redirects aren't followed, so a request body is never replayed
    /// elsewhere; a redirect is reported as the server's answer.
    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>, FetchError> {
        check_hop(url)?;
        let response = self
            .agent()
            .post(url)
            .header("Content-Type", content_type)
            .send(body)
            .map_err(|e| self.error(e, url))?;
        self.read(response, url)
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

    fn sends_requests(&self) -> bool {
        false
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
    /// Requests the latest [`validate_online`] call sent to the network.
    sent: usize,
    /// The CRLs each CRL URL (escaped) gave at its latest fetch.
    crls_by_url: HashMap<String, Vec<Arc<Crl>>>,
}

impl Fetched {
    /// How many requests the latest [`validate_online`] call actually sent
    /// to the network (ruling P5). URLs refused before any I/O (https://,
    /// other schemes, local hosts) and calls to [`OfflineFetcher`] count 0.
    pub fn requests(&self) -> usize {
        self.sent
    }

    /// Whether the CRL URL `shown` (escaped) gave a CRL that is still
    /// current at `time`. A CRL without nextUpdate never counts as current
    /// here, so it is fetched again when asked.
    fn crl_current(&self, shown: &str, time: chrono::DateTime<chrono::Utc>) -> bool {
        self.crls_by_url.get(shown).is_some_and(|crls| {
            crls.iter()
                .any(|c| c.next_update.is_some_and(|next| time <= next))
        })
    }
}

const NOT_CERTIFICATES: &str = "The response has no certificates in it.";
const NOT_A_CRL: &str = "The response isn't a CRL.";

/// One [`validate_online`] call: what has been fetched and what may still be.
///
/// Certificates fetched by an earlier call aren't fetched again. CRLs and
/// OCSP answers are, when what an earlier call got isn't current at the
/// validation time (ruling F-g). Within one call nothing is asked twice.
struct Session<'a> {
    fetcher: &'a dyn Fetcher,
    out: Fetched,
    /// Escaped URLs fetched by earlier calls.
    before: HashSet<String>,
    /// Escaped URLs fetched by this call, for certificates or CRLs.
    tried: HashSet<String>,
    /// (URL, certificate, issuer key) pairs this call asked an OCSP
    /// responder about.
    asked: HashSet<(String, [u8; 32], [u8; 32])>,
    /// Requests this call may still send.
    budget: usize,
}

impl<'a> Session<'a> {
    fn new(fetcher: &'a dyn Fetcher, already: &Fetched) -> Self {
        let mut out = already.clone();
        out.sent = 0;
        Session {
            fetcher,
            out,
            before: already.log.iter().map(|e| e.url.clone()).collect(),
            tried: HashSet::new(),
            asked: HashSet::new(),
            budget: MAX_FETCHES,
        }
    }

    /// Calls the fetcher for `url` once it passes [`check_url`]; a refused
    /// URL costs nothing. `None` when the budget is spent.
    fn send(
        &mut self,
        url: &str,
        call: impl FnOnce(&dyn Fetcher) -> Result<Vec<u8>, FetchError>,
    ) -> Option<Result<Vec<u8>, String>> {
        if let Err(e) = check_url(url) {
            return Some(Err(e.to_string()));
        }
        if self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        if self.fetcher.sends_requests() {
            self.out.sent += 1;
        }
        Some(call(self.fetcher).map_err(|e| e.to_string()))
    }

    /// GETs `url` unless this call already did, an earlier call did and
    /// `refresh` is false, or the budget is spent.
    fn get(&mut self, url: &str, refresh: bool) -> Option<(String, Result<Vec<u8>, String>)> {
        let shown = sanitize_text(url);
        if self.tried.contains(&shown) || (!refresh && self.before.contains(&shown)) {
            return None;
        }
        let body = self.send(url, |f| f.get(url))?;
        self.tried.insert(shown.clone());
        Some((shown, body))
    }

    fn fetch_ca_issuers(&mut self, url: &str) {
        let Some((shown, body)) = self.get(url, false) else {
            return;
        };
        let outcome = body.and_then(|bytes| {
            let mut certs: Vec<_> = extract_input(&bytes)
                .map_err(|_| NOT_CERTIFICATES.to_string())?
                .certificates()
                .cloned()
                .collect();
            let n = certs.len();
            certs.truncate(MAX_CERTS_PER_RESPONSE);
            self.out.certs.extend(certs);
            match n {
                0 => Err(NOT_CERTIFICATES.to_string()),
                1 => Ok("Got 1 certificate".to_string()),
                n if n > MAX_CERTS_PER_RESPONSE => Ok(format!(
                    "Got {n} certificates and used the first {MAX_CERTS_PER_RESPONSE}"
                )),
                n => Ok(format!("Got {n} certificates")),
            }
        });
        self.out.log.push(FetchLogEntry {
            url: shown,
            outcome,
        });
    }

    /// Fetches the CRL at `url` unless what it gave before is current at
    /// `time`.
    fn fetch_crl(&mut self, url: &str, time: chrono::DateTime<chrono::Utc>) {
        let refresh = !self.out.crl_current(&sanitize_text(url), time);
        let Some((shown, body)) = self.get(url, refresh) else {
            return;
        };
        let mut got = Vec::new();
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
            got.clone_from(&crls);
            self.out.crls.extend(crls);
            Ok(text)
        });
        self.out.crls_by_url.insert(shown.clone(), got);
        self.out.log.push(FetchLogEntry {
            url: shown,
            outcome,
        });
    }

    /// Asks the responder at `url` about `cert`, issued by `issuer`, unless
    /// this call already did, or an answer about this pair is current at
    /// `time`. A new answer replaces the old ones for the pair.
    fn fetch_ocsp(
        &mut self,
        url: &str,
        cert: &Certificate,
        issuer: &Certificate,
        time: chrono::DateTime<chrono::Utc>,
    ) {
        let cert_sha256 = cert.fingerprint_sha256();
        let issuer_spki_sha256 = issuer.spki.sha256();
        let same_pair = |e: &OcspEvidence| {
            e.url == url
                && e.cert_sha256 == cert_sha256
                && e.issuer_spki_sha256 == issuer_spki_sha256
        };
        let key = (url.to_string(), cert_sha256, issuer_spki_sha256);
        if self.asked.contains(&key)
            || self
                .out
                .ocsp
                .iter()
                .any(|e| same_pair(e) && e.is_current_at(time))
        {
            return;
        }
        let outcome = match ocsp::try_build_request(cert, issuer) {
            None => {
                Err("This certificate's serial number is too long for an OCSP request.".to_string())
            }
            Some(request) => {
                let Some(body) =
                    self.send(url, |f| f.post(url, "application/ocsp-request", &request))
                else {
                    return;
                };
                self.asked.insert(key);
                body.and_then(|body| ocsp::check_response(&body, cert, issuer, time))
            }
        };
        self.out.log.push(FetchLogEntry {
            url: sanitize_text(url),
            outcome: match &outcome {
                Ok(a) => Ok(match a.status {
                    OcspStatus::Good => "OCSP: good",
                    OcspStatus::Revoked { .. } => "OCSP: revoked",
                    OcspStatus::Unknown => "OCSP: unknown",
                }
                .to_string()),
                Err(e) => Err(e.clone()),
            },
        });
        let (this_update, next_update) = match &outcome {
            Ok(a) => (Some(a.this_update), a.next_update),
            Err(_) => (None, None),
        };
        self.out.ocsp.retain(|e| !same_pair(e));
        self.out.ocsp.push(OcspEvidence {
            url: url.to_string(),
            cert_sha256,
            issuer_spki_sha256,
            outcome: outcome.map(|a| a.status),
            this_update,
            next_update,
        });
    }

    /// Fetches what `result` lacks. Returns whether anything was tried.
    fn fetch_round(&mut self, result: &ValidationResult, input: &ValidationInput) -> bool {
        let before = self.out.log.len();
        if !result.anchored
            && let Some(top) = result.certs.last()
        {
            for url in access_urls(&top.cert, &AccessMethod::CaIssuers) {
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
                    self.fetch_crl(&url, input.time);
                }
                if let Some(issuer) = result.certs.get(i + 1) {
                    for url in access_urls(cert, &AccessMethod::Ocsp) {
                        self.fetch_ocsp(&url, cert, &issuer.cert, input.time);
                    }
                }
            }
        }
        self.out.log.len() != before
    }
}

/// The http(s) URIs of `cert`'s AIA entries with `method`, at most
/// [`MAX_URLS_PER_CERT`]. Others (ldap://, …) are skipped without a log line.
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
        .filter(|u| is_web_url(u))
        .take(MAX_URLS_PER_CERT)
        .collect()
}

/// The http(s) fullName URIs of `cert`'s CRL distribution points, unless a point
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
        .filter(|u| is_web_url(u))
        .take(MAX_URLS_PER_CERT)
        .collect()
}

/// Whether the revocation check wasn't done, or failed only for want of a
/// CRL ([`crate::validate::Check::missing_evidence`]).
fn lacks_revocation_evidence(report: &CertReport) -> bool {
    report.checks.iter().any(|c| {
        c.kind == CheckKind::Revocation
            && (c.status == Status::NotChecked || (c.status == Status::Fail && c.missing_evidence))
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
/// `already` included. Certificate URLs in `already.log` aren't fetched
/// again; CRLs and OCSP answers in `already` are, when they aren't current
/// at `input.time`.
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
    use crate::validate::{
        CertBadge, Check, CheckKind, PolicyInput, Purpose, RevocationMode, Verdict,
    };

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
            "/to-small-relative" => reply(&mut s, "301 Moved", "Location: small\r\n", b""),
            "/to-localhost" => reply(
                &mut s,
                "302 Found",
                &format!("Location: http://localhost:{port}/small\r\n"),
                b"",
            ),
            "/to-https" => reply(
                &mut s,
                "307 Temporary Redirect",
                &format!("Location: https://127.0.0.1:{port}/small\r\n"),
                b"",
            ),
            "/to-link-local" => reply(
                &mut s,
                "302 Found",
                "Location: //169.254.169.254/latest\r\n",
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
        assert_eq!(
            f.get(&format!("{base}/to-small-relative")),
            Ok(b"abc".to_vec())
        );
        assert_eq!(
            f.get(&format!("{base}/loop")).unwrap_err().to_string(),
            "Couldn't connect: it was redirected more than 3 times."
        );
    }

    #[test]
    fn every_redirect_hop_is_checked() {
        let base = serve();
        let port = base.rsplit(':').next().unwrap();
        let f = HttpFetcher::default();
        assert_eq!(
            f.get(&format!("{base}/to-localhost"))
                .unwrap_err()
                .to_string(),
            format!(
                "http://localhost:{port}/small points to this computer or a link-local address, so Rusty ASN.1 won't fetch it."
            )
        );
        assert_eq!(
            f.get(&format!("{base}/to-link-local"))
                .unwrap_err()
                .to_string(),
            "http://169.254.169.254/latest points to this computer or a link-local address, so Rusty ASN.1 won't fetch it."
        );
        assert_eq!(
            f.get(&format!("{base}/to-https")).unwrap_err().to_string(),
            format!(
                "https://127.0.0.1:{port}/small can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it."
            )
        );
    }

    #[test]
    fn local_hosts_are_refused() {
        for url in [
            "http://localhost/",
            "http://LOCALHOST:8080/x",
            "http://foo.localhost/",
            "http://localhost./",
            "http://127.0.0.1/",
            "http://127.9.8.7:81/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://0.0.0.0/",
            "http://0/",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/",
            "http://[::]:8080/",
            "http://[0:0:0:0:0:0:0:1]/",
            "http://[fe80::1%25en0]/",
            "http://[FEBF::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::127.0.0.1]/",
            "http://user:pw@127.0.0.1/",
            "http://ca.example.test@localhost/x",
        ] {
            assert_eq!(
                check_url(url).map_err(|e| e.to_string()),
                Err(format!(
                    "{url} points to this computer or a link-local address, so Rusty ASN.1 won't fetch it."
                )),
                "{url}"
            );
        }
        for url in [
            "http://192.168.1.10/crl",
            "http://10.0.0.1/",
            "http://172.16.0.1:8080/",
            "http://[2001:db8::1]/",
            "http://[fec0::1]/",
            "http://1abc.example/",
            "http://localhost.example.test/",
            "http://127.0.0.1.example.test/",
            "http://ca.example.test/?u=http://127.0.0.1/",
        ] {
            assert_eq!(check_url(url), Ok(()), "{url}");
        }
    }

    /// DER helpers to give the leaf other URLs. The certificate's bytes (and
    /// so its signature) stay the same; only the decoded extension changes.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.push(0x81);
            out.push(content.len() as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn with_ext(c: &Certificate, oid: const_oid::ObjectIdentifier, value: Vec<u8>) -> Certificate {
        let mut c = c.clone();
        let e = c.extensions.iter_mut().find(|e| e.oid == oid).unwrap();
        e.value = value;
        c
    }

    fn aia(entries: &[(const_oid::ObjectIdentifier, &str)]) -> Vec<u8> {
        let inner: Vec<u8> = entries
            .iter()
            .flat_map(|(m, url)| {
                let mut ad = tlv(0x06, m.as_bytes());
                ad.extend(tlv(0x86, url.as_bytes()));
                tlv(0x30, &ad)
            })
            .collect();
        tlv(0x30, &inner)
    }

    fn crldp(url: &str) -> Vec<u8> {
        tlv(
            0x30,
            &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &tlv(0x86, url.as_bytes())))),
        )
    }

    fn leaf_with(
        aia_entries: &[(const_oid::ObjectIdentifier, &str)],
        crl: Option<&str>,
    ) -> Arc<Certificate> {
        let mut c = with_ext(
            &cert("leaf.pem"),
            crate::oids::AUTHORITY_INFO_ACCESS,
            aia(aia_entries),
        );
        if let Some(url) = crl {
            c = with_ext(&c, crate::oids::CRL_DISTRIBUTION_POINTS, crldp(url));
        }
        Arc::new(c)
    }

    #[test]
    fn crl_fetching_follows_the_typed_marker_not_the_wording() {
        // Final review M8: whether a failed revocation check wants a CRL is
        // carried by the check itself, not read from its explanation.
        let report = |status, text: &str, missing| CertReport {
            cert: cert("leaf.pem"),
            source: "target".into(),
            is_anchor: false,
            checks: vec![Check {
                missing_evidence: missing,
                ..Check::new(CheckKind::Revocation, status, text)
            }],
            link: None,
            validity: crate::validate::ValidityState::Current,
        };
        assert!(!lacks_revocation_evidence(&report(
            Status::Fail,
            "No CRL from Rusty Test Issuing CA was found.",
            false
        )));
        assert!(lacks_revocation_evidence(&report(
            Status::Fail,
            "Reworded: nothing from Rusty Test Issuing CA.",
            true
        )));
        assert!(lacks_revocation_evidence(&report(
            Status::NotChecked,
            "Not checked: no CRL from Rusty Test Issuing CA was found.",
            false
        )));
        assert!(!lacks_revocation_evidence(&report(
            Status::Pass,
            "Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01.",
            false
        )));
    }

    const INT_CRL_URL: &str = "http://crl.example.test/int.crl";
    const ROOT_CRL_URL: &str = "http://crl.example.test/root.crl";

    #[test]
    fn fetching_again_refreshes_crls_that_are_out_of_date() {
        // Final review I3, ruling F-g. At T1 (2025-07-01) int-stale.crl is
        // current; at T2 (2026-06-01) it has expired, so fetching again asks
        // for the CRL again although its URL was fetched before.
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input("leaf.pem", &anchors, vec![&pool]);
        input.time = t("2025-07-01");
        let f = map(
            &[
                (INT_CRL_URL, raw("int-stale.crl")),
                (ROOT_CRL_URL, raw("root.crl")),
            ],
            &[],
        );
        let (r, first) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(r.verdict, Verdict::Valid);
        assert!(first.requests() > 0);

        // The same time again: everything is current, so nothing is asked.
        let none = map(&[], &[]);
        let (r, same) = validate_online(&input, &none, &first);
        assert_eq!(r.verdict, Verdict::Valid);
        assert!(none.requests.lock().unwrap().is_empty());
        assert_eq!(same.requests(), 0);

        // Later: the CRL is stale, so it is fetched again; the server now
        // has a current one.
        input.time = t("2026-06-01");
        let g = map(&[(INT_CRL_URL, raw("int.crl"))], &[]);
        let (r, later) = validate_online(&input, &g, &first);
        let asked = g.requests.lock().unwrap().clone();
        assert!(asked.contains(&INT_CRL_URL.to_string()), "{asked:?}");
        assert!(!asked.contains(&ROOT_CRL_URL.to_string()), "{asked:?}");
        assert_eq!(
            r.verdict,
            Verdict::Valid,
            "{}",
            expl(&r, 0, CheckKind::Revocation)
        );
        // Only this call's requests are counted.
        assert_eq!(later.requests(), asked.len());
    }

    #[test]
    fn fetching_again_asks_again_for_ocsp_answers_that_are_out_of_date() {
        // Final review C2/I3: an answer judged at 2040 is not current at
        // 2026-06-01 (before its thisUpdate), so the pair is asked again.
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input("leaf.pem", &anchors, vec![&pool]);
        let f = map(&[], &[(OCSP_URL, raw("ocsp-good.der"))]);
        let (r, first) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(
            expl(&r, 0, CheckKind::Revocation),
            "Not revoked according to the OCSP responder at http://ocsp.example.test."
        );
        input.time = t("2026-06-01");
        let g = map(&[], &[(OCSP_URL, raw("ocsp-good.der"))]);
        let (r, later) = validate_online(&input, &g, &first);
        let asked = g.requests.lock().unwrap().clone();
        assert_eq!(
            asked.iter().filter(|u| *u == OCSP_URL).count(),
            1,
            "{asked:?}"
        );
        assert_ne!(status_of(&r, 0), Status::Pass);
        // The new answer replaces the old one for the same pair.
        assert_eq!(later.ocsp.len(), 1);
        assert!(later.ocsp[0].outcome.is_err());
        assert_eq!(later.requests(), asked.len());
    }

    fn status_of(r: &ValidationResult, i: usize) -> Status {
        r.certs[i]
            .checks
            .iter()
            .find(|c| c.kind == CheckKind::Revocation)
            .unwrap()
            .status
    }

    #[test]
    fn requests_count_only_sent_requests() {
        // Ruling P5: an https:// caIssuers URL is refused before any I/O.
        let f = map(&[], &[]);
        let anchors = root_anchors();
        let mut input = input("leaf.pem", &anchors, Vec::new());
        input.target = leaf_with(
            &[(
                crate::oids::AD_CA_ISSUERS,
                "https://ca.example.test/int.cer",
            )],
            None,
        );
        input.revocation = RevocationMode::Off;
        let (_, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(fetched.log.len(), 1);
        assert!(fetched.log[0].outcome.is_err());
        assert_eq!(fetched.requests(), 0);
        assert!(f.requests.lock().unwrap().is_empty());

        // Offline, nothing goes out either.
        let input = self::input("leaf.pem", &anchors, Vec::new());
        let (_, fetched) = validate_online(&input, &OfflineFetcher, &Fetched::default());
        assert!(!fetched.log.is_empty());
        assert_eq!(fetched.requests(), 0);

        // Requests that reach a fetcher count, for the latest call only
        // (T19 #4).
        let f = map(&[(CA_URL, raw("int.pem"))], &[]);
        let (_, first) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(first.requests(), f.requests.lock().unwrap().len());
        assert!(first.requests() > 0);
        let g = map(&[], &[(OCSP_URL, raw("ocsp-good.der"))]);
        let mut again = first.clone();
        again.ocsp.clear();
        let (_, second) = validate_online(&input, &g, &again);
        assert!(second.requests() > 0);
        assert_eq!(second.requests(), g.requests.lock().unwrap().len());
    }

    #[test]
    fn ca_issuers_response_is_capped() {
        let one = std::fs::read_to_string(fixture_path("int.pem")).unwrap();
        let many = one.repeat(70);
        let f = map(&[(CA_URL, many.into_bytes())], &[]);
        let anchors = root_anchors();
        let mut input = input("leaf.pem", &anchors, Vec::new());
        input.revocation = RevocationMode::Off;
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_eq!(fetched.certs.len(), 64);
        assert_eq!(
            fetched.log[0].outcome,
            Ok("Got 70 certificates and used the first 64".to_string())
        );
        assert!(r.anchored);
    }

    #[test]
    fn only_web_urls_are_fetched_or_logged() {
        let f = map(&[], &[]);
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input("leaf.pem", &anchors, vec![&pool]);
        input.target = leaf_with(
            &[(crate::oids::AD_OCSP, "ldap://ocsp.example.test/")],
            Some("ldap://crl.example.test/int.crl"),
        );
        let (_, fetched) = validate_online(&input, &f, &Fetched::default());
        // Only the Issuing CA's own http:// CRL is asked for.
        assert!(
            fetched.log.iter().all(|e| !e.url.starts_with("ldap")),
            "{:?}",
            fetched.log
        );
        assert_eq!(
            *f.requests.lock().unwrap(),
            ["http://crl.example.test/root.crl"]
        );
    }

    #[test]
    fn ocsp_fetch_errors_are_escaped_once() {
        let f = map(&[], &[]);
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let mut input = input("leaf.pem", &anchors, vec![&pool]);
        input.target = leaf_with(
            &[(crate::oids::AD_OCSP, "https://ocsp.example.test/\nx")],
            None,
        );
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        let want = "https://ocsp.example.test/\\0Ax can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it";
        let entry = fetched
            .log
            .iter()
            .find(|e| e.url.starts_with("https"))
            .unwrap();
        assert_eq!(entry.url, "https://ocsp.example.test/\\0Ax");
        assert_eq!(entry.outcome, Err(format!("{want}.")));
        let text = expl(&r, 0, CheckKind::Revocation);
        assert!(
            text.ends_with(&format!("couldn't confirm it either: {want}.")),
            "{text}"
        );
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

        // A second run with what was fetched asks again only for what isn't
        // current: the CRL that wasn't there (needed for the Issuing CA). The
        // certificate and the current OCSP answer aren't asked for again.
        let again = map(&[], &[]);
        let (r2, fetched2) = validate_online(&input, &again, &fetched);
        assert_eq!(r2.verdict, Verdict::Valid);
        assert_eq!(*again.requests.lock().unwrap(), [ROOT_CRL_URL]);
        assert_eq!(fetched2.requests(), 1);
        assert_eq!(fetched2.ocsp.len(), 1);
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
    fn an_old_revoked_ocsp_answer_still_revokes() {
        // Fix-wave re-review N1: BestEffort, no CRL, a revoked answer
        // without nextUpdate made 2026-12-20, fetched at 2040.
        let f = map(&[], &[(OCSP_URL, raw("ocsp-revoked-no-next.der"))]);
        let anchors = root_anchors();
        let pool = CertPool::new("bundle.pem", vec![cert("int.pem")]);
        let input = input("leaf-revoked.pem", &anchors, vec![&pool]);
        let (r, fetched) = validate_online(&input, &f, &Fetched::default());
        assert_ne!(r.verdict, Verdict::Valid);
        assert_eq!(r.certs[0].badge(), CertBadge::Revoked);
        assert!(
            fetched
                .log
                .iter()
                .any(|e| e.url == OCSP_URL && e.outcome == Ok("OCSP: revoked".to_string())),
            "{:?}",
            fetched.log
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

    #[test]
    fn resolved_local_addresses_are_dropped() {
        let addrs: Vec<SocketAddr> = [
            "127.0.0.1:80",
            "127.53.0.1:80",
            "0.0.0.0:80",
            "169.254.169.254:80",
            "[::1]:80",
            "[::]:80",
            "[fe80::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:169.254.0.1]:80",
            "192.168.1.10:80",
            "10.0.0.1:8080",
            "172.16.0.1:80",
            "93.184.216.34:80",
            "[2001:db8::1]:80",
            "[::ffff:192.0.2.1]:80",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let kept: Vec<String> = remote_addresses(addrs)
            .iter()
            .map(|a| a.to_string())
            .collect();
        assert_eq!(
            kept,
            [
                "192.168.1.10:80",
                "10.0.0.1:8080",
                "172.16.0.1:80",
                "93.184.216.34:80",
                "[2001:db8::1]:80",
                "[::ffff:192.0.2.1]:80",
            ]
        );
        assert!(remote_addresses(["127.0.0.1:80".parse().unwrap()]).is_empty());
    }

    #[test]
    fn the_resolver_refuses_local_only_hosts() {
        use ureq::unversioned::resolver::Resolver;
        let resolve = |url: &str| {
            RemoteOnlyResolver.resolve(
                &url.parse().unwrap(),
                &ureq::config::Config::default(),
                Default::default(),
            )
        };
        for url in [
            "http://[::1]:1/",
            "http://0.0.0.0:1/",
            "http://169.254.1.1:1/",
        ] {
            let e = resolve(url).unwrap_err();
            assert_eq!(
                HttpFetcher::default().error(e, url),
                FetchError::LocalAddress(url.to_string()),
                "{url}"
            );
        }
        assert_eq!(
            resolve("http://192.168.1.10:1/")
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            ["192.168.1.10:1".parse::<SocketAddr>().unwrap()]
        );
    }
}
