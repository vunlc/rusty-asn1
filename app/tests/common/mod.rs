//! Helpers shared by the app's integration tests. Each test file compiles this module on its own and uses
//! only some of it, so unused helpers are allowed.
#![allow(dead_code)]

use egui_kittest::kittest::Queryable;
use pki_core::privkey::{KeyAlgorithm, PrivateKey};
use pki_core::spec::subject::{SubjectInput, SubjectRow};
use pki_core::spec::template::builtin_templates;
use pki_core::workspace::{IssueInput, IssueSubjectKey, ItemId};
use rusty_asn1::app::RustyApp;
use std::path::{Path, PathBuf};

pub type Harness = egui_kittest::Harness<'static, RustyApp>;

thread_local! {
    /// The temp folders a test made; they are removed when the test's thread ends.
    static TEMP_DIRS: std::cell::RefCell<Vec<tempfile::TempDir>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A new temp folder that lasts until the test ends, then is removed (with any keys made in it).
pub fn temp_dir() -> PathBuf {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    TEMP_DIRS.with(|dirs| dirs.borrow_mut().push(dir));
    path
}

/// A 1280×800 harness on a new temp config dir.
pub fn harness() -> Harness {
    harness_in(temp_dir())
}

/// A 1280×800 harness on `config_dir`, so a second harness can see what the first one saved.
pub fn harness_in(config_dir: PathBuf) -> Harness {
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, config_dir))
}

/// The path of a generated fixture in pki-core's test data (`m3/int.p12`, `leaf.pem`, …).
pub fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/pki-core/tests/data/fixtures")
        .join(name)
}

/// A generated fixture from pki-core's test data.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A bundled sample from `assets/samples`.
pub fn sample(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../assets/samples")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Midnight UTC on `date` (`YYYY-MM-DD`).
pub fn t(date: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
}

pub fn has(h: &Harness, label: &str) -> bool {
    h.query_all_by_label(label).next().is_some()
}

/// The last button with `label`: the screen's button, not the sidebar item of the same name.
pub fn click_last(h: &mut Harness, label: &str) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, label)
        .last()
        .unwrap_or_else(|| panic!("no button {label}"))
        .click();
    h.run();
}

/// The sidebar item: the first button with `label`.
pub fn click_sidebar(h: &mut Harness, label: &str) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, label)
        .next()
        .unwrap_or_else(|| panic!("no button {label}"))
        .click();
    h.run();
}

/// Switch to the light theme, whatever the harness starts with.
pub fn light(h: &mut Harness) {
    h.run();
    if h.ctx.global_style().visuals.dark_mode {
        h.get_by_label("Light mode").click();
        h.run();
    }
}

/// Open a new workspace `ws` in a temp folder, with the clock at 2026-06-01. Returns its folder. The temp
/// folder is shown as `~`, so the status bar reads `~/ws · …` on every run.
pub fn with_workspace(h: &mut Harness) -> PathBuf {
    let home = temp_dir();
    let dir = home.join("ws");
    h.state_mut().ws.home = Some(home);
    h.state_mut().clock = Some(t("2026-06-01"));
    assert!(rusty_asn1::workspace::open_at(h.state_mut(), &dir));
    h.run();
    dir
}

/// Generate a key and add it to the open workspace.
pub fn add_key(h: &mut Harness, name: &str, alg: KeyAlgorithm) -> ItemId {
    let now = h.state().now();
    let key = PrivateKey::generate(alg).unwrap();
    h.state_mut()
        .ws
        .open
        .as_mut()
        .expect("a workspace is open")
        .add_key(name, key, now)
        .unwrap()
}

fn issue_input(
    name: &str,
    key: ItemId,
    template: &str,
    signer: Option<ItemId>,
    start: chrono::DateTime<chrono::Utc>,
) -> IssueInput {
    let template = builtin_templates()
        .into_iter()
        .find(|t| t.name == template)
        .unwrap();
    IssueInput {
        name: name.into(),
        from: IssueSubjectKey::Key(key),
        subject: SubjectInput::Rows(vec![SubjectRow::new("CN", name)]),
        extensions: template.extensions,
        validity: template.validity,
        start,
        signer,
        hash: None,
        serial: None,
    }
}

/// A workspace (opened when none is) holding P-256 keys `root` and `api`, the self-signed CA `Test Root`
/// and the TLS server certificate `api.example.test` it signed, all made with the pki-core API.
/// Returns `(root_key, root, leaf_key, leaf)`.
pub fn with_ca_and_leaf(h: &mut Harness) -> (ItemId, ItemId, ItemId, ItemId) {
    if h.state().ws.open.is_none() {
        with_workspace(h);
    }
    let root_key = add_key(h, "root", KeyAlgorithm::P256);
    let leaf_key = add_key(h, "api", KeyAlgorithm::P256);
    let now = h.state().now();
    let ws = h.state_mut().ws.open.as_mut().unwrap();
    let root = ws
        .issue(&issue_input("Test Root", root_key, "CA", None, now), now)
        .unwrap();
    let leaf = ws
        .issue(
            &issue_input("api.example.test", leaf_key, "TLS server", Some(root), now),
            now,
        )
        .unwrap();
    h.run();
    (root_key, root, leaf_key, leaf)
}
