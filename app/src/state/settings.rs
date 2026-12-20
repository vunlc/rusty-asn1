//! User settings: theme, view toggles, the recent-files list and the workspaces.

use crate::theme::ThemePref;
use asn1_core::value::ViewOptions;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "settings.json";
const MAX_RECENT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ViewToggles {
    pub show_offset: bool,
    pub show_length: bool,
    pub show_tag_number: bool,
    pub show_path: bool,
    pub integer_as_hex: bool,
    pub iso_dates: bool,
    pub raw_hex: bool,
}

impl Default for ViewToggles {
    fn default() -> Self {
        Self {
            show_offset: true,
            show_length: true,
            show_tag_number: false,
            show_path: false,
            integer_as_hex: false,
            iso_dates: false,
            raw_hex: false,
        }
    }
}

impl ViewToggles {
    pub fn view_options(&self) -> ViewOptions {
        ViewOptions {
            integer_as_hex: self.integer_as_hex,
            iso_dates: self.iso_dates,
            raw_hex: self.raw_hex,
            ..ViewOptions::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemePref,
    pub view: ViewToggles,
    pub recent: Vec<PathBuf>,
    pub validate: ValidatePrefs,
    pub workspaces: WorkspacePrefs,
}

/// The workspaces the switcher offers, and whether the private-key notice was read.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct WorkspacePrefs {
    /// Most recent first, at most ten.
    pub recent: Vec<PathBuf>,
    /// Reopened at start-up when its folder is still there.
    pub last: Option<PathBuf>,
    pub key_notice_seen: bool,
}

impl WorkspacePrefs {
    /// Newest first, no duplicates, at most ten entries.
    pub fn push_recent(&mut self, p: PathBuf) {
        self.recent.retain(|r| *r != p);
        self.recent.insert(0, p);
        self.recent.truncate(MAX_RECENT);
    }
}

/// Where the Validate screen takes its trust anchors from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrustPref {
    #[default]
    OsRoots,
    AnchorFile,
    Both,
    /// The CAs the open workspace trusts.
    Workspace,
}

/// The Validate screen's choices, kept between runs.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ValidatePrefs {
    /// Empty means `tls-server`.
    pub purpose: String,
    pub trust: TrustPref,
    pub anchor_file: Option<PathBuf>,
}

impl Settings {
    /// Falls back to the defaults when the file is missing or unreadable.
    pub fn load(dir: &Path) -> Settings {
        std::fs::read_to_string(dir.join(FILE))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(super::to_io)?;
        super::write_atomic(dir, FILE, text.as_bytes())
    }

    /// Newest first, no duplicates, at most ten entries.
    pub fn push_recent(&mut self, p: PathBuf) {
        self.recent.retain(|r| *r != p);
        self.recent.insert(0, p);
        self.recent.truncate(MAX_RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_recent_cap() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        for i in 0..12 {
            s.push_recent(format!("/f{i}").into());
        }
        s.push_recent("/f5".into());
        assert_eq!(s.recent.len(), 10);
        assert_eq!(s.recent[0], PathBuf::from("/f5"));
        s.save(d.path()).unwrap();
        assert_eq!(Settings::load(d.path()).recent, s.recent);
    }

    #[test]
    fn validate_prefs_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let prefs = ValidatePrefs {
            purpose: "email".into(),
            trust: TrustPref::Both,
            anchor_file: Some("/a.pem".into()),
        };
        let s = Settings {
            validate: prefs.clone(),
            ..Settings::default()
        };
        s.save(d.path()).unwrap();
        assert_eq!(Settings::load(d.path()).validate, prefs);
        // A settings file from before M2 has no such field.
        std::fs::write(d.path().join("settings.json"), r#"{"recent":["/x"]}"#).unwrap();
        let old = Settings::load(d.path());
        assert_eq!(old.validate, ValidatePrefs::default());
        assert_eq!(old.validate.trust, TrustPref::OsRoots);
        assert_eq!(old.recent, vec![PathBuf::from("/x")]);
    }

    #[test]
    fn workspace_prefs_roundtrip_and_cap() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        for i in 0..12 {
            s.workspaces.push_recent(format!("/w{i}").into());
        }
        s.workspaces.push_recent("/w3".into());
        s.workspaces.last = Some("/w3".into());
        s.workspaces.key_notice_seen = true;
        assert_eq!(s.workspaces.recent.len(), 10);
        assert_eq!(s.workspaces.recent[0], PathBuf::from("/w3"));
        s.save(d.path()).unwrap();
        assert_eq!(Settings::load(d.path()).workspaces, s.workspaces);
        // A settings file from before M3 has no such field.
        std::fs::write(d.path().join("settings.json"), r#"{"recent":["/x"]}"#).unwrap();
        assert_eq!(
            Settings::load(d.path()).workspaces,
            WorkspacePrefs::default()
        );
    }

    #[test]
    fn corrupt_settings_fall_back_to_default() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("settings.json"), "{nope").unwrap();
        assert!(Settings::load(d.path()).recent.is_empty());
    }

    #[test]
    fn view_toggle_defaults_and_options() {
        let v = ViewToggles::default();
        assert!(v.show_offset && v.show_length && !v.show_tag_number && !v.show_path);
        let o = ViewToggles { raw_hex: true, ..v }.view_options();
        assert!(o.raw_hex && !o.integer_as_hex && !o.iso_dates);
    }

    #[test]
    fn save_creates_missing_dir_and_leaves_no_temp() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("a/b");
        Settings::default().save(&sub).unwrap();
        let names: Vec<_> = std::fs::read_dir(&sub)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("settings.json")]);
    }
}
