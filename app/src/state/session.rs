//! The open-tabs session, saved so unsaved work survives a restart.

use asn1_core::input::InputFormat;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "session.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTab {
    pub name: String,
    pub path: Option<PathBuf>,
    /// The document's unsaved DER bytes, Base64-encoded.
    pub unsaved_b64: Option<String>,
    pub selected: Option<Vec<usize>>,
    /// The format Save writes, stored with unsaved bytes. Missing in sessions from before it was recorded.
    #[serde(default)]
    pub format: Option<StoredFormat>,
    /// The PEM labels the document was read with, stored with unsaved bytes.
    #[serde(default)]
    pub pem_labels: Vec<String>,
    /// Text typed in the input view that doesn't parse, so isn't in the document yet.
    #[serde(default)]
    pub unsaved_text: Option<String>,
    /// The bytes an untitled tab was opened from when they don't parse, Base64-encoded: as they were, where
    /// the input text would only hold them as lossy UTF-8.
    #[serde(default)]
    pub unparsed_b64: Option<String>,
}

/// `InputFormat` as stored in the session file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoredFormat {
    Der,
    Pem,
    Base64,
    Hex,
}

impl From<InputFormat> for StoredFormat {
    fn from(format: InputFormat) -> Self {
        match format {
            InputFormat::Der => Self::Der,
            InputFormat::Pem => Self::Pem,
            InputFormat::Base64 => Self::Base64,
            InputFormat::Hex => Self::Hex,
        }
    }
}

impl From<StoredFormat> for InputFormat {
    fn from(format: StoredFormat) -> Self {
        match format {
            StoredFormat::Der => Self::Der,
            StoredFormat::Pem => Self::Pem,
            StoredFormat::Base64 => Self::Base64,
            StoredFormat::Hex => Self::Hex,
        }
    }
}

pub fn save_session(dir: &Path, tabs: &[SessionTab]) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(tabs).map_err(super::to_io)?;
    super::write_atomic(dir, FILE, text.as_bytes())
}

/// A missing or corrupt file gives an empty session.
pub fn load_session(dir: &Path) -> Vec<SessionTab> {
    std::fs::read_to_string(dir.join(FILE))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let tabs = vec![SessionTab {
            name: "x".into(),
            path: None,
            unsaved_b64: Some("MAMCAQE=".into()),
            selected: Some(vec![0, 0]),
            format: Some(StoredFormat::Pem),
            pem_labels: vec!["CERTIFICATE".into()],
            unsaved_text: Some("30 zz".into()),
            unparsed_b64: Some("//4AgA==".into()),
        }];
        save_session(d.path(), &tabs).unwrap();
        assert_eq!(load_session(d.path()), tabs);
    }

    #[test]
    fn sessions_without_a_format_still_load() {
        let d = tempfile::tempdir().unwrap();
        let old = r#"[{"name":"x","path":null,"unsaved_b64":"MAMCAQE=","selected":null}]"#;
        std::fs::write(d.path().join("session.json"), old).unwrap();
        let tabs = load_session(d.path());
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].format, None);
        assert!(tabs[0].pem_labels.is_empty());
        assert_eq!(tabs[0].unparsed_b64, None);
    }

    #[test]
    fn corrupt_or_missing_session_is_empty() {
        let d = tempfile::tempdir().unwrap();
        assert!(load_session(d.path()).is_empty());
        std::fs::write(d.path().join("session.json"), "[{nope").unwrap();
        assert!(load_session(d.path()).is_empty());
    }
}
