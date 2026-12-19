//! The open-tabs session, saved so unsaved work survives a restart.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "session.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTab {
    pub name: String,
    pub path: Option<PathBuf>,
    pub unsaved_b64: Option<String>,
    pub selected: Option<Vec<usize>>,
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
        }];
        save_session(d.path(), &tabs).unwrap();
        assert_eq!(
            load_session(d.path())[0].unsaved_b64.as_deref(),
            Some("MAMCAQE=")
        );
    }

    #[test]
    fn corrupt_or_missing_session_is_empty() {
        let d = tempfile::tempdir().unwrap();
        assert!(load_session(d.path()).is_empty());
        std::fs::write(d.path().join("session.json"), "[{nope").unwrap();
        assert!(load_session(d.path()).is_empty());
    }
}
