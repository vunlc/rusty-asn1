use egui_kittest::kittest::Queryable;
use rusty_asn1::app::{RustyApp, Screen};
use rusty_asn1::theme::ThemePref;

fn harness() -> egui_kittest::Harness<'static, RustyApp> {
    let dir = tempfile::tempdir().unwrap().keep();
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, dir))
}

/// Force the theme, whatever the harness starts with.
fn ensure_dark(h: &mut egui_kittest::Harness<'static, RustyApp>, dark: bool) {
    h.run();
    if h.ctx.global_style().visuals.dark_mode != dark {
        h.get_by_label(if dark { "Dark mode" } else { "Light mode" }).click();
        h.run();
    }
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    assert_eq!(h.ctx.global_style().visuals.dark_mode, dark);
}

#[test]
fn launches_to_empty_workbench() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    h.get_by_label("Open ASN.1 data");
    h.get_by_label("Open file…");
    h.snapshot("empty_workbench");
}

#[test]
fn launches_to_empty_workbench_dark() {
    let mut h = harness();
    ensure_dark(&mut h, true);
    h.get_by_label("Open ASN.1 data");
    h.snapshot("empty_workbench_dark");
}

#[test]
fn sidebar_switches_to_tools() {
    let mut h = harness();
    h.get_by_label("Tools").click();
    h.run();
    assert!(matches!(h.state().screen, Screen::Tool(_)));
}

#[test]
fn plus_adds_a_tab_and_close_removes_it() {
    let mut h = harness();
    h.run();
    h.get_by_label("New document").click();
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
    assert_eq!(h.state().active, Some(0));
    h.get_by_label("Untitled 1");
    h.get_by_label("Close Untitled 1").click();
    h.run();
    assert!(h.state().tabs.is_empty());
    assert_eq!(h.state().active, None);
    h.get_by_label("Open ASN.1 data");
}

#[test]
fn theme_toggle_flips_theme() {
    let mut h = harness();
    h.run();
    let before = h.ctx.global_style().visuals.dark_mode;
    let label = if before { "Light mode" } else { "Dark mode" };
    h.get_by_label(label).click();
    h.run();
    assert_ne!(h.ctx.global_style().visuals.dark_mode, before);
}

fn dir_harness(dir: std::path::PathBuf) -> egui_kittest::Harness<'static, RustyApp> {
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, dir))
}

#[test]
fn unsaved_tab_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.state_mut().open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    {
        let doc = h.state_mut().tabs[0].doc.as_mut().unwrap();
        let id = doc.tree().by_path(&asn1_core::tree::NodePath(vec![0, 0])).unwrap();
        doc.set_content(id, vec![0x02]).unwrap();
    }
    h.state_mut().save_session_now();
    let h2 = dir_harness(dir.path().to_path_buf());
    let app = h2.state();
    assert_eq!(app.tabs.len(), 1);
    assert!(app.tabs[0].is_dirty());
    assert_eq!(app.tabs[0].doc.as_ref().unwrap().bytes(), &[0x30, 0x03, 0x02, 0x01, 0x02]);
}

#[test]
fn missing_file_tab_is_dropped_with_toast() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("gone.der");
    rusty_asn1::state::save_session(
        dir.path(),
        &[rusty_asn1::state::SessionTab {
            name: "gone.der".into(),
            path: Some(missing.clone()),
            unsaved_b64: None,
            selected: None,
        }],
    )
    .unwrap();
    let h = dir_harness(dir.path().to_path_buf());
    let app = h.state();
    assert!(app.tabs.is_empty());
    assert_eq!(
        app.toasts[0].text,
        format!("\"gone.der\" is no longer at {} and was not restored.", missing.display())
    );
}

#[test]
fn garbage_bytes_open_as_input_with_banner() {
    let mut h = harness();
    h.run();
    h.state_mut().open_bytes("pic.png".into(), vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a], None);
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, rusty_asn1::workbench::TabView::Input);
    assert!(tab.doc.is_none());
    assert!(tab.input_error.as_deref().unwrap().starts_with("This doesn't look like ASN.1"));
}

#[test]
fn theme_pref_persists() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    let was_dark = h.ctx.global_style().visuals.dark_mode;
    h.get_by_label(if was_dark { "Light mode" } else { "Dark mode" }).click();
    h.run();
    drop(h);
    let want = if was_dark { ThemePref::Light } else { ThemePref::Dark };
    assert_eq!(rusty_asn1::state::Settings::load(dir.path()).theme, want);
    // The kittest harness overrides the theme after the app is built, so check the context directly.
    let ctx = egui::Context::default();
    let app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
    assert_eq!(app.settings.theme, want);
    let expected = if was_dark { egui::ThemePreference::Light } else { egui::ThemePreference::Dark };
    assert_eq!(ctx.options(|o| o.theme_preference), expected);
}

#[test]
fn too_large_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(asn1_core::input::MAX_INPUT_BYTES as u64 + 1).unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    h.state_mut().open_path(&big);
    assert!(h.state().tabs.is_empty());
    assert!(h.state().toasts[0].text.starts_with("This file is 16.0 MB."));
}

fn write_session(dir: &std::path::Path, tab: rusty_asn1::state::SessionTab) {
    rusty_asn1::state::save_session(dir, &[tab]).unwrap();
}

#[test]
fn invalid_session_tab_is_kept_with_error() {
    let dir = tempfile::tempdir().unwrap();
    let st = rusty_asn1::state::SessionTab {
        name: "bad".into(),
        path: None,
        unsaved_b64: Some("!!!not base64".into()),
        selected: None,
    };
    write_session(dir.path(), st.clone());
    let mut h = dir_harness(dir.path().to_path_buf());
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, rusty_asn1::workbench::TabView::Input);
    assert!(tab.doc.is_none());
    assert!(tab.input_error.as_deref().unwrap().starts_with("\"bad\" couldn't be restored: "));
    h.state_mut().save_session_now();
    assert_eq!(rusty_asn1::state::load_session(dir.path()), vec![st]);
}

#[test]
fn oversized_unsaved_b64_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let big = "A".repeat(asn1_core::input::MAX_INPUT_BYTES * 4 / 3 + 8);
    write_session(
        dir.path(),
        rusty_asn1::state::SessionTab { name: "big".into(), path: None, unsaved_b64: Some(big), selected: None },
    );
    let h = dir_harness(dir.path().to_path_buf());
    let tab = &h.state().tabs[0];
    assert!(tab.doc.is_none());
    assert!(tab.input_error.as_deref().unwrap().contains("couldn't be restored"));
}

#[test]
fn relative_path_is_stored_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    // Cargo runs integration tests from the package directory.
    h.state_mut().open_path(std::path::Path::new("../assets/samples/X509.cer"));
    let path = h.state().tabs[0].path.clone().unwrap();
    assert!(path.is_absolute());
    assert_eq!(h.state().settings.recent[0], path);
}

#[test]
fn private_key_tab_is_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    let pem = std::fs::read("../assets/samples/PKCS8_EC_PRIVATE.pem").unwrap();
    h.state_mut().open_bytes("key.pem".into(), pem, None);
    assert!(h.state().tabs[0].doc.is_some());
    h.state_mut().save_session_now();
    assert!(rusty_asn1::state::load_session(dir.path()).is_empty());
    let text = std::fs::read_to_string(dir.path().join("session.json")).unwrap();
    assert!(!text.contains("key.pem"));
}

#[cfg(unix)]
#[test]
fn config_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("cfg");
    let mut h = dir_harness(cfg.clone());
    h.state_mut().open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.state_mut().save_settings();
    h.state_mut().save_session_now();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&cfg), 0o700);
    assert_eq!(mode(&cfg.join("settings.json")), 0o600);
    assert_eq!(mode(&cfg.join("session.json")), 0o600);
}
