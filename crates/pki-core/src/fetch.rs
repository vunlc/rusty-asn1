//! TEMPORARY API stub for the app lane. Task 12 replaces this file with the
//! real fetchers; nothing here does any I/O.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error(
        "{0} can't be fetched: Rusty ASN.1 has no TLS library. Download it yourself and open it."
    )]
    HttpsUnsupported(String),
    #[error("{0} isn't an http:// address, so it can't be fetched.")]
    UnsupportedScheme(String),
    #[error("The response is larger than 16 MiB.")]
    TooLarge,
    #[error("The server answered {0}.")]
    Http(u16),
    #[error("Couldn't connect: {0}.")]
    Network(String),
}

pub trait Fetcher: Send + Sync {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError>;
    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Vec<u8>, FetchError>;
}

/// `https://` is unsupported, anything but `http://` is the wrong scheme.
pub fn check_url(url: &str) -> Result<(), FetchError> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("http://") {
        Ok(())
    } else if lower.starts_with("https://") {
        Err(FetchError::HttpsUnsupported(url.to_string()))
    } else {
        Err(FetchError::UnsupportedScheme(url.to_string()))
    }
}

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

impl Fetcher for HttpFetcher {
    fn get(&self, _url: &str) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Network("not available yet".into()))
    }
    fn post(&self, _url: &str, _content_type: &str, _body: &[u8]) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Network("not available yet".into()))
    }
}

/// Canned answers for tests; every call is logged.
#[derive(Default)]
pub struct MapFetcher {
    pub get: HashMap<String, Vec<u8>>,
    pub post: HashMap<String, Vec<u8>>,
    pub requests: Mutex<Vec<String>>,
}

impl Fetcher for MapFetcher {
    fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        self.requests.lock().unwrap().push(url.to_string());
        self.get.get(url).cloned().ok_or(FetchError::Http(404))
    }
    fn post(&self, url: &str, _content_type: &str, _body: &[u8]) -> Result<Vec<u8>, FetchError> {
        self.requests.lock().unwrap().push(url.to_string());
        self.post.get(url).cloned().ok_or(FetchError::Http(404))
    }
}

/// Every call fails: network access is turned off.
pub struct OfflineFetcher;

impl Fetcher for OfflineFetcher {
    fn get(&self, _url: &str) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Network("network access is turned off".into()))
    }
    fn post(&self, _url: &str, _content_type: &str, _body: &[u8]) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Network("network access is turned off".into()))
    }
}

#[derive(Debug, Clone)]
pub struct FetchLogEntry {
    pub url: String,
    pub outcome: Result<String, String>,
}

/// Everything fetched so far (stub: the data only; Task 12 adds `validate_online`).
#[derive(Debug, Clone, Default)]
pub struct Fetched {
    pub certs: Vec<std::sync::Arc<crate::cert::Certificate>>,
    pub crls: Vec<std::sync::Arc<crate::crl::Crl>>,
    pub ocsp: Vec<crate::validate::OcspEvidence>,
    pub log: Vec<FetchLogEntry>,
}

impl Fetched {
    pub fn requests(&self) -> usize {
        self.log.len()
    }
}
