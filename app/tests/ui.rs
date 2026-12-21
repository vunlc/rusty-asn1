use egui_kittest::kittest::{NodeT, Queryable};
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
        h.get_by_label(if dark { "Dark" } else { "Light" }).click();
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
    let label = if before { "Light" } else { "Dark" };
    h.get_by_label(label).click();
    h.run();
    assert_ne!(h.ctx.global_style().visuals.dark_mode, before);
}

#[test]
fn theme_switch_shows_both_choices_and_keeps_the_current_one() {
    let mut h = harness();
    h.run();
    let before = h.ctx.global_style().visuals.dark_mode;
    h.get_by_label("Light");
    h.get_by_label("Dark");
    // Clicking the theme already in use changes nothing.
    h.get_by_label(if before { "Dark" } else { "Light" })
        .click();
    h.run();
    assert_eq!(h.ctx.global_style().visuals.dark_mode, before);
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
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    {
        let doc = h.state_mut().tabs[0].doc.as_mut().unwrap();
        let id = doc
            .tree()
            .by_path(&asn1_core::tree::NodePath(vec![0, 0]))
            .unwrap();
        doc.set_content(id, vec![0x02]).unwrap();
    }
    h.state_mut().save_session_now();
    let h2 = dir_harness(dir.path().to_path_buf());
    let app = h2.state();
    assert_eq!(app.tabs.len(), 1);
    assert!(app.tabs[0].is_dirty());
    assert_eq!(
        app.tabs[0].doc.as_ref().unwrap().bytes(),
        &[0x30, 0x03, 0x02, 0x01, 0x02]
    );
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
            ..Default::default()
        }],
    )
    .unwrap();
    let h = dir_harness(dir.path().to_path_buf());
    let app = h.state();
    assert!(app.tabs.is_empty());
    assert_eq!(
        app.toasts[0].text,
        format!(
            "\"gone.der\" is no longer at {} and was not restored.",
            missing.display()
        )
    );
}

#[test]
fn garbage_bytes_open_as_input_with_banner() {
    let mut h = harness();
    h.run();
    h.state_mut().open_bytes(
        "pic.png".into(),
        vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
        None,
    );
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, rusty_asn1::workbench::TabView::Input);
    assert!(tab.doc.is_none());
    assert!(
        tab.input_error
            .as_deref()
            .unwrap()
            .starts_with("This doesn't look like DER, PEM, Base64 or hex. Check")
    );
}

#[test]
fn theme_pref_persists() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    let was_dark = h.ctx.global_style().visuals.dark_mode;
    h.get_by_label(if was_dark { "Light" } else { "Dark" })
        .click();
    h.run();
    drop(h);
    let want = if was_dark {
        ThemePref::Light
    } else {
        ThemePref::Dark
    };
    assert_eq!(rusty_asn1::state::Settings::load(dir.path()).theme, want);
    // The kittest harness overrides the theme after the app is built, so check the context directly.
    let ctx = egui::Context::default();
    let app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
    assert_eq!(app.settings.theme, want);
    let expected = if was_dark {
        egui::ThemePreference::Light
    } else {
        egui::ThemePreference::Dark
    };
    assert_eq!(ctx.options(|o| o.theme_preference), expected);
}

#[test]
fn too_large_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(asn1_core::input::MAX_INPUT_BYTES as u64 + 1)
        .unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    h.state_mut().open_path(&big);
    assert!(h.state().tabs.is_empty());
    assert!(
        h.state().toasts[0]
            .text
            .starts_with("This file is 16.0 MB.")
    );
}

#[test]
fn too_large_file_reports_its_real_size() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len(40 * 1024 * 1024).unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    h.state_mut().open_path(&big);
    assert!(h.state().tabs.is_empty());
    assert_eq!(
        h.state().toasts[0].text,
        "This file is 40.0 MB. Rusty ASN.1 opens files up to 16 MiB."
    );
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
        ..Default::default()
    };
    write_session(dir.path(), st.clone());
    let mut h = dir_harness(dir.path().to_path_buf());
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, rusty_asn1::workbench::TabView::Input);
    assert!(tab.doc.is_none());
    assert!(
        tab.input_error
            .as_deref()
            .unwrap()
            .starts_with("\"bad\" couldn't be restored: ")
    );
    h.state_mut().save_session_now();
    assert_eq!(rusty_asn1::state::load_session(dir.path()), vec![st]);
}

#[test]
fn oversized_unsaved_b64_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let big = "A".repeat(asn1_core::input::MAX_INPUT_BYTES * 4 / 3 + 8);
    write_session(
        dir.path(),
        rusty_asn1::state::SessionTab {
            name: "big".into(),
            path: None,
            unsaved_b64: Some(big),
            selected: None,
            ..Default::default()
        },
    );
    let h = dir_harness(dir.path().to_path_buf());
    let tab = &h.state().tabs[0];
    assert!(tab.doc.is_none());
    assert!(
        tab.input_error
            .as_deref()
            .unwrap()
            .contains("couldn't be restored")
    );
}

#[test]
fn oversized_unsaved_text_is_not_saved_in_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.state_mut().new_input_tab();
    h.state_mut().tabs[0].input_text = "A".repeat(asn1_core::input::MAX_INPUT_BYTES + 1);
    h.state_mut().save_session_now();
    let stored = rusty_asn1::state::load_session(dir.path());
    assert!(stored.iter().all(|t| t.unsaved_text.is_none()));
    let size = std::fs::metadata(dir.path().join("session.json"))
        .unwrap()
        .len();
    assert!(size < 4096, "session.json is {size} bytes");
}

#[test]
fn oversized_unsaved_text_is_refused_on_restore() {
    let dir = tempfile::tempdir().unwrap();
    write_session(
        dir.path(),
        rusty_asn1::state::SessionTab {
            name: "big".into(),
            unsaved_text: Some("A".repeat(asn1_core::input::MAX_INPUT_BYTES + 1)),
            ..Default::default()
        },
    );
    let mut h = dir_harness(dir.path().to_path_buf());
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, rusty_asn1::workbench::TabView::Input);
    assert!(tab.doc.is_none());
    assert!(tab.input_text.is_empty());
    let error = tab.input_error.as_deref().unwrap();
    assert!(
        error.starts_with("\"big\" couldn't be restored: ") && error.contains("16 MiB"),
        "{error}"
    );
    // Nor is it written back.
    h.state_mut().save_session_now();
    let size = std::fs::metadata(dir.path().join("session.json"))
        .unwrap()
        .len();
    assert!(size < 4096, "session.json is {size} bytes");
}

#[test]
fn relative_path_is_stored_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    // Cargo runs integration tests from the package directory.
    h.state_mut()
        .open_path(std::path::Path::new("../assets/samples/X509.cer"));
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
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.state_mut().save_settings();
    h.state_mut().save_session_now();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&cfg), 0o700);
    assert_eq!(mode(&cfg.join("settings.json")), 0o600);
    assert_eq!(mode(&cfg.join("session.json")), 0o600);
}

fn open_sample(h: &mut egui_kittest::Harness<'static, RustyApp>, file: &str) {
    let bytes = std::fs::read(format!("../assets/samples/{file}")).unwrap();
    h.state_mut().open_bytes(file.into(), bytes, None);
    h.run();
}

#[test]
fn opens_sample_and_shows_certificate() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    assert!(h.query_all_by_label("SEQUENCE").next().is_some());
    // The tree's root label and the new "Certificate" view segment.
    assert_eq!(h.query_all_by_label("Certificate").count(), 2);
}

#[test]
fn garbage_input_shows_error_banner() {
    let mut h = harness();
    h.run();
    h.state_mut()
        .open_bytes("pic.png".into(), b"\x89PNG\r\n\x1a\n....".to_vec(), None);
    h.run();
    h.get_by_label_contains("This doesn't look like DER, PEM, Base64 or hex.");
}

fn selected_id(h: &egui_kittest::Harness<'static, RustyApp>) -> Option<usize> {
    h.state().tabs[0].selected_id()
}

#[test]
fn arrow_keys_navigate_the_tree() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    h.state_mut().tabs[0].select(0);
    h.run();
    h.key_press(egui::Key::ArrowDown);
    h.run();
    assert_eq!(selected_id(&h), Some(1));
    // Node 1 (tbsCertificate) is expanded by default: Left collapses it, Right expands it again.
    h.key_press(egui::Key::ArrowLeft);
    h.run();
    assert_eq!(selected_id(&h), Some(1));
    let collapsed = h.state_mut().tabs[0].visible_rows().len();
    h.key_press(egui::Key::ArrowRight);
    h.run();
    assert!(h.state_mut().tabs[0].visible_rows().len() > collapsed);
    // Down goes into the children; Left on a collapsed node goes to its parent.
    h.key_press(egui::Key::ArrowDown);
    h.run();
    let child = selected_id(&h).unwrap();
    let tree = h.state().tabs[0].doc.as_ref().unwrap().tree();
    assert_eq!(tree.node(child).parent, Some(1));
    h.key_press(egui::Key::ArrowLeft);
    h.run();
    assert_eq!(selected_id(&h), Some(1));
}

#[test]
fn left_on_a_leaf_selects_its_parent() {
    let mut h = harness();
    h.run();
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.run();
    h.state_mut().tabs[0].select(1);
    h.run();
    h.key_press(egui::Key::ArrowLeft);
    h.run();
    assert_eq!(selected_id(&h), Some(0));
}

fn type_search(h: &mut egui_kittest::Harness<'static, RustyApp>, text: &str) {
    let field = h.get_by_label("Search");
    field.click();
    field.type_text(text);
    h.run();
}

#[test]
fn search_finds_and_cycles() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    type_search(&mut h, "commonName");
    let n = h.state().tabs[0].search_hits.len();
    assert!(n >= 2, "{n} hits");
    h.get_by_label(&format!("1 of {n}"));
    h.key_press(egui::Key::Enter);
    h.run();
    h.get_by_label(&format!("2 of {n}"));
    assert_eq!(
        h.state().tabs[0].selected_id(),
        Some(h.state().tabs[0].search_hits[1])
    );
}

#[test]
fn search_finds_dotted_oid() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    type_search(&mut h, "2.5.4.3");
    assert!(!h.state().tabs[0].search_hits.is_empty());
}

#[test]
fn expand_all_is_disabled_for_large_trees() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509_CRL.crl");
    assert!(h.state().tabs[0].doc.as_ref().unwrap().tree().count() > 5_000);
    assert!(h.get_by_label("Expand all").accesskit_node().is_disabled());
    open_sample(&mut h, "X509.cer");
    assert!(!h.get_by_label("Expand all").accesskit_node().is_disabled());
}

#[test]
fn opens_a_sample_from_the_menu() {
    let mut h = harness();
    h.run();
    h.get_by_label("Samples").click();
    h.run();
    h.get_by_label("X509.cer").click();
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
    assert_eq!(h.state().tabs[0].name, "X509.cer");
    // The tree's root label and the new "Certificate" view segment.
    assert_eq!(h.query_all_by_label("Certificate").count(), 2);
}

#[test]
fn missing_recent_file_toasts_and_disappears() {
    let dir = tempfile::tempdir().unwrap();
    let gone = dir.path().join("gone.cer");
    let mut h = dir_harness(dir.path().join("cfg"));
    h.state_mut().settings.recent = vec![gone.clone()];
    h.run();
    h.get_by_label("Recent");
    h.get_by_label("gone.cer").click();
    h.run();
    assert!(h.state().tabs.is_empty());
    assert_eq!(
        h.state().toasts[0].text,
        format!("\"gone.cer\" is no longer at {}.", gone.display())
    );
    assert!(h.state().settings.recent.is_empty());
    assert!(h.query_by_label("gone.cer").is_none());
}

#[test]
fn recent_file_opens() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.cer");
    std::fs::copy("../assets/samples/X509.cer", &file).unwrap();
    let mut h = dir_harness(dir.path().join("cfg"));
    h.state_mut().settings.recent = vec![file];
    h.run();
    h.get_by_label("a.cer").click();
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
}

#[test]
fn view_toggle_is_saved_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    open_sample(&mut h, "X509.cer");
    h.get_by_label("View options").click();
    h.run();
    h.get_by_label("Show path").click();
    h.run();
    assert!(h.state().settings.view.show_path);
    assert!(rusty_asn1::state::Settings::load(dir.path()).view.show_path);
}

#[test]
fn very_deep_nesting_opens_and_renders() {
    let mut der = vec![0x02, 0x01, 0x00];
    for _ in 0..2_000 {
        let len = der.len();
        let mut hdr = vec![0x30];
        if len < 0x80 {
            hdr.push(len as u8);
        } else if len < 0x100 {
            hdr.extend([0x81, len as u8]);
        } else {
            hdr.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        hdr.extend(der);
        der = hdr;
    }
    let mut h = harness();
    h.run();
    h.state_mut().open_bytes("deep.der".into(), der, None);
    h.run();
    let tab = &mut h.state_mut().tabs[0];
    let Some(doc) = &tab.doc else {
        panic!("deep file should parse")
    };
    let deepest = doc.tree().count() - 1;
    tab.select(deepest);
    assert_eq!(tab.visible_rows().len(), deepest + 1);
    h.run();
}

#[test]
fn tree_certificate_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    let bytes = std::fs::read("../assets/samples/X509.cer").unwrap();
    h.state_mut().open_bytes("X509.cer".into(), bytes, None);
    h.state_mut().tabs[0].select(3);
    h.run();
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("tree_certificate");
}

#[test]
fn backspace_to_previous_query_searches_again() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509_CRL.crl");
    assert!(h.state().tabs[0].doc.as_ref().unwrap().tree().count() > 20_000);
    let field = h.get_by_label("Search");
    field.click();
    field.type_text("integer");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    let hits = h.state().tabs[0].search_hits.len();
    assert!(hits > 0);
    h.get_by_label("Search").type_text("x");
    h.run();
    assert!(h.state().tabs[0].search_hits.is_empty());
    h.key_press(egui::Key::Backspace);
    h.run();
    assert_eq!(h.state().tabs[0].search, "integer");
    h.key_press(egui::Key::Enter);
    h.run();
    assert_eq!(h.state().tabs[0].search_hits.len(), hits);
    assert!(h.query_by_label("No matches").is_none());
}

#[test]
fn doc_changed_clears_stale_search() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    type_search(&mut h, "sequence");
    assert!(h.state().tabs[0].search_hits.len() > 3);
    {
        let tab = &mut h.state_mut().tabs[0];
        tab.select(*tab.search_hits.last().unwrap());
        tab.doc = Some(
            asn1_core::document::Document::from_bytes(vec![0x30, 0x03, 0x02, 0x01, 0x01]).unwrap(),
        );
        tab.doc_changed();
        assert!(tab.search_hits.is_empty());
        assert_eq!(tab.selected, None);
    }
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    let tab = &h.state().tabs[0];
    assert_eq!(tab.search_hits, vec![0]);
}

#[test]
fn same_size_edit_refreshes_rows() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    let tab = &mut h.state_mut().tabs[0];
    let before = tab.visible_rows().len();
    let key = tab.doc_generation;
    // Same node count and byte length, different shape: a sequence of two integers becomes one nested.
    tab.collapse_all();
    tab.doc = Some(
        asn1_core::document::Document::from_bytes(vec![
            0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02,
        ])
        .unwrap(),
    );
    tab.doc_changed();
    assert_ne!(tab.doc_generation, key);
    let rows = tab.visible_rows().to_vec();
    assert_ne!(rows.len(), before);
    assert_eq!(rows, vec![0]);
}

#[test]
fn clicking_tree_row_updates_status() {
    let mut h = harness();
    h.run();
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x2A], None);
    h.run();
    h.get_by_label("INTEGER").click();
    h.run();
    h.get_by_label_contains("offset 0x2 · header 2 · content 1 · depth 1");
}

#[test]
fn clicking_hex_byte_selects_node_and_reveals_it() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    let bytes = std::fs::read("../assets/samples/X509.cer").unwrap();
    h.state_mut().open_bytes("X509.cer".into(), bytes, None);
    h.run();
    h.state_mut().tabs[0].collapse_all();
    h.state_mut().tabs[0].invalidate_rows();
    h.run();
    // The first row of the hex view, under its title and column headings; the byte at offset 9 is the
    // version INTEGER's tag.
    let pos = egui::pos2(958.0, 146.0);
    h.hover_at(pos);
    h.run();
    for pressed in [true, false] {
        h.event(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        h.run();
    }
    h.get_by_label_contains("offset 0x9 · header 2");
    let tab = &mut h.state_mut().tabs[0];
    assert!(tab.visible_rows().len() > 1, "ancestors should be expanded");
    assert!(tab.selected_id().is_some());
}

#[test]
fn hex_selection_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, true);
    let bytes = std::fs::read("../assets/samples/X509.cer").unwrap();
    h.state_mut().open_bytes("X509.cer".into(), bytes, None);
    // An OID deep in the tree, so the hex view highlights an inner element rather than a top-level one.
    let oid = {
        let tree = h.state().tabs[0].doc.as_ref().unwrap().tree();
        tree.preorder()
            .filter(|&id| tree.node(id).tag.number == 6)
            .max_by_key(|&id| tree.node(id).depth)
            .unwrap()
    };
    h.state_mut().tabs[0].select(oid);
    h.run();
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("hex_selection");
}

#[test]
fn paste_text_opens_a_pasted_text_tab_in_input_view() {
    let mut h = harness();
    h.run();
    h.get_by_label("Paste text").click();
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
    assert_eq!(h.state().tabs[0].name, "Pasted text");
    assert_eq!(
        h.state().tabs[0].view,
        rusty_asn1::workbench::TabView::Input
    );
    h.get_by_label("Input text");
    h.get_by_label("Structure");
}

#[test]
fn typed_text_is_parsed_after_the_debounce() {
    let mut h = harness();
    h.run();
    h.get_by_label("Paste text").click();
    h.run();
    h.get_by_role(egui::Role::TextInput).type_text("MAMCAQE=");
    h.run();
    for _ in 0..20 {
        h.step();
    }
    let tab = &h.state().tabs[0];
    assert_eq!(
        tab.doc.as_ref().map(|d| d.bytes().to_vec()),
        Some(vec![0x30, 3, 2, 1, 1])
    );
}

#[test]
fn input_view_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    let bytes = std::fs::read("../assets/samples/X509.cer").unwrap();
    h.state_mut().open_bytes("X509.cer".into(), bytes, None);
    h.run();
    h.get_by_label("Input text").click();
    h.run();
    // Text that is not ASN.1 input: the real parse error banner.
    h.state_mut().tabs[0].input_text = "30 82 01 91 30 81 xyz!".into();
    let app = h.state_mut();
    rusty_asn1::workbench::input_panel::apply_input(&mut app.tabs[0], &app.schemas);
    assert!(h.state().tabs[0].input_error.is_some());
    h.run();
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("input_view");
}

#[test]
fn unparsed_private_key_text_is_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.get_by_label("Paste text").click();
    h.run();
    h.state_mut().tabs[0].input_text = "-----BEGIN PRIVATE KEY-----\nnot yet parsed".into();
    assert!(h.state().tabs[0].holds_private_key());
    h.state_mut().save_session_now();
    assert!(rusty_asn1::state::load_session(dir.path()).is_empty());
    let text = std::fs::read_to_string(dir.path().join("session.json")).unwrap();
    assert!(!text.contains("PRIVATE") && !text.contains("Pasted text"));
}

#[test]
fn clearing_the_editor_is_not_refilled() {
    let mut h = harness();
    h.run();
    open_sample(&mut h, "X509.cer");
    h.get_by_label("Input text").click();
    h.run();
    assert!(!h.state().tabs[0].input_text.is_empty());
    let editor = h.get_by_role(egui::Role::TextInput);
    editor.click();
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    h.run();
    h.key_press(egui::Key::Backspace);
    h.run();
    for _ in 0..20 {
        h.step();
    }
    assert!(h.state().tabs[0].input_text.is_empty());
}

fn open_small(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.run();
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.run();
}

fn doc_bytes(h: &egui_kittest::Harness<'static, RustyApp>) -> Vec<u8> {
    h.state().tabs[0].doc.as_ref().unwrap().bytes().to_vec()
}

/// The tree row with this label (the details pane repeats the selected row's type).
fn tree_row<'a>(
    h: &'a egui_kittest::Harness<'static, RustyApp>,
    label: &'a str,
) -> egui_kittest::Node<'a> {
    h.get_all_by_label(label)
        .find(|n| n.accesskit_node().role() == egui::Role::Button)
        .unwrap()
}

/// The button with this label nearest the middle of the window: the one in a modal dialog.
fn modal_button<'a>(
    h: &'a egui_kittest::Harness<'static, RustyApp>,
    label: &'a str,
) -> egui_kittest::Node<'a> {
    let middle = egui::pos2(640.0, 400.0);
    h.get_all_by_label(label)
        .min_by(|a, b| {
            a.rect()
                .center()
                .distance(middle)
                .total_cmp(&b.rect().center().distance(middle))
        })
        .unwrap()
}

/// Click a text field, select everything in it and type `text` over it.
fn retype(h: &mut egui_kittest::Harness<'static, RustyApp>, label: &str, text: &str) {
    h.get_by_label(label).click();
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    h.run();
    h.key_press(egui::Key::Backspace);
    h.run();
    h.get_by_label(label).type_text(text);
    h.run();
}

#[test]
fn edit_integer_via_details() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "2");
    h.get_by_label("Apply").click();
    h.run();
    assert_eq!(doc_bytes(&h), vec![0x30, 0x03, 0x02, 0x01, 0x02]);
    assert!(h.state().tabs[0].is_dirty());
    h.get_by_label_contains("t ●");
}

#[test]
fn closing_dirty_tab_asks_to_save() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "2");
    h.get_by_label("Apply").click();
    h.run();
    h.get_by_label("Close t").click();
    h.run();
    h.get_by_label_contains("Save changes to");
    assert_eq!(h.state().tabs.len(), 1);
    // Escape is Cancel: the tab stays.
    h.key_press(egui::Key::Escape);
    h.run();
    assert!(h.query_by_label_contains("Save changes to").is_none());
    assert_eq!(h.state().tabs.len(), 1);
    // Don't save closes it.
    h.get_by_label("Close t").click();
    h.run();
    h.get_by_label("Don't save").click();
    h.run();
    assert!(h.state().tabs.is_empty());
}

#[test]
fn closing_clean_tab_closes_at_once() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("Close t").click();
    h.run();
    assert!(h.state().tabs.is_empty());
    assert!(h.query_by_label_contains("Save changes to").is_none());
}

#[test]
fn save_from_close_dialog_writes_the_file_and_closes() {
    let mut h = harness();
    h.run();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.der");
    std::fs::write(&path, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    h.state_mut().open_path(&path);
    h.run();
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "7");
    h.get_by_label("Apply").click();
    h.run();
    h.get_by_label("Close t.der").click();
    h.run();
    modal_button(&h, "Save").click();
    h.run();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        vec![0x30, 0x03, 0x02, 0x01, 0x07]
    );
    assert!(h.state().tabs.is_empty());
    assert!(h.state().toasts.iter().any(|t| t.text == "Saved t.der"));
}

#[test]
fn delete_via_context_menu() {
    let mut h = harness();
    h.run();
    h.state_mut().open_bytes(
        "t".into(),
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00, 0x00],
        None,
    );
    h.state_mut().tabs[0].doc = Some(
        asn1_core::document::Document::from_bytes(vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00])
            .unwrap(),
    );
    h.state_mut().tabs[0].doc_changed();
    h.run();
    h.get_by_label("NULL").click_secondary();
    h.run();
    h.get_by_label("Delete").click();
    h.run();
    assert_eq!(doc_bytes(&h), vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    assert!(h.query_by_label("NULL").is_none());
    // Undo with the keyboard brings it back.
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Z);
    h.run();
    assert_eq!(
        doc_bytes(&h),
        vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00]
    );
    h.key_press_modifiers(
        egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
        egui::Key::Z,
    );
    h.run();
    assert_eq!(doc_bytes(&h), vec![0x30, 0x03, 0x02, 0x01, 0x01]);
}

#[test]
fn copy_element_and_paste_after_duplicates_a_node() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click_secondary();
    h.run();
    h.get_by_label("Copy element").click();
    h.run();
    assert_eq!(h.state().clipboard, Some(vec![0x02, 0x01, 0x01]));
    tree_row(&h, "INTEGER").click_secondary();
    h.run();
    h.get_by_label("Paste after").click();
    h.run();
    assert_eq!(
        doc_bytes(&h),
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
    );
    assert_eq!(
        h.query_all_by_label("INTEGER").count(),
        3,
        "two rows and the details header"
    );
    assert_eq!(
        h.state().tabs[0].selected,
        Some(asn1_core::tree::NodePath(vec![0, 1]))
    );
}

#[test]
fn undo_toolbar_button_follows_history() {
    let mut h = harness();
    open_small(&mut h);
    assert!(h.get_by_label("Undo").accesskit_node().is_disabled());
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "5");
    h.get_by_label("Apply").click();
    h.run();
    assert!(!h.get_by_label("Undo").accesskit_node().is_disabled());
    assert!(h.get_by_label("Redo").accesskit_node().is_disabled());
    h.get_by_label("Undo").click();
    h.run();
    assert_eq!(doc_bytes(&h), vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    assert!(!h.state().tabs[0].is_dirty());
    h.get_by_label("Redo").click();
    h.run();
    assert_eq!(doc_bytes(&h), vec![0x30, 0x03, 0x02, 0x01, 0x05]);
}

#[test]
fn view_hashes_hands_the_element_to_the_tool() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click_secondary();
    h.run();
    h.get_by_label("View hashes").click();
    h.run();
    let app = h.state();
    assert_eq!(app.screen, Screen::Tool(rusty_asn1::app::ToolKind::Hashes));
    assert_eq!(
        app.tool_input,
        Some(("t › INTEGER".to_owned(), vec![0x02, 0x01, 0x01]))
    );
}

#[test]
fn parse_as_asn1_opens_a_new_tab() {
    let mut h = harness();
    h.run();
    // An OCTET STRING holding two elements, which isn't shown as encapsulated.
    h.state_mut().open_bytes(
        "t".into(),
        vec![0x30, 0x06, 0x04, 0x04, 0x05, 0x00, 0x05, 0x00],
        None,
    );
    h.run();
    tree_row(&h, "OCTET STRING").click_secondary();
    h.run();
    h.get_by_label("Parse as ASN.1").click();
    h.run();
    let app = h.state();
    assert_eq!(app.tabs.len(), 2);
    let title = &app.tabs[1].name;
    assert!(title.starts_with("t › "), "{title}");
    assert_eq!(
        app.tabs[1].doc.as_ref().unwrap().bytes(),
        &[0x05, 0x00, 0x05, 0x00]
    );
    assert_eq!(app.tabs[1].view, rusty_asn1::workbench::TabView::Tree);
    assert_eq!(app.active, Some(1));
}

#[test]
fn details_editor_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    let bytes = std::fs::read("../assets/samples/X509.cer").unwrap();
    h.state_mut().open_bytes("X509.cer".into(), bytes, None);
    h.run();
    // The serial number.
    let id = h.state().tabs[0]
        .doc
        .as_ref()
        .unwrap()
        .tree()
        .by_path(&asn1_core::tree::NodePath(vec![0, 0, 1]))
        .unwrap();
    h.state_mut().tabs[0].select(id);
    h.run();
    retype(&mut h, "Value", "12a");
    h.get_by_label_contains("INTEGER must be");
    h.hover_at(egui::pos2(900.0, 300.0));
    h.run();
    h.snapshot("details_editor");
}

#[test]
fn add_element_inserts_after() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click_secondary();
    h.run();
    h.get_by_label("Add element…").click();
    h.run();
    h.get_by_label("Add element");
    h.get_by_label("Insert after").click();
    h.run();
    assert_eq!(
        doc_bytes(&h),
        vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x30, 0x00]
    );
    assert!(
        h.query_by_label("Insert after").is_none(),
        "the form closes after inserting"
    );
    assert_eq!(
        h.state().tabs[0].selected,
        Some(asn1_core::tree::NodePath(vec![0, 1]))
    );
}

#[test]
fn large_value_is_not_editable() {
    let mut h = harness();
    h.run();
    let content = vec![0x41u8; 70_000];
    let mut bytes = vec![0x04, 0x83, 0x01, 0x11, 0x70];
    bytes.extend(&content);
    h.state_mut().open_bytes("big".into(), bytes, None);
    h.state_mut().tabs[0].select(0);
    h.run();
    h.get_by_label(
        "This value is 70000 bytes, too large to edit here. Use Save element as… to export it.",
    );
    assert!(h.query_by_label("Apply").is_none());
}

#[test]
fn shortcuts_are_ignored_while_the_close_prompt_is_open() {
    let mut h = harness();
    open_small(&mut h);
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "2");
    h.get_by_label("Apply").click();
    h.run();
    h.get_by_label("Close t").click();
    h.run();
    h.get_by_label_contains("Save changes to");
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Z);
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::S);
    h.run();
    assert_eq!(
        doc_bytes(&h),
        vec![0x30, 0x03, 0x02, 0x01, 0x02],
        "no undo behind the dialog"
    );
    assert!(h.state().close_prompt.is_some());
    assert!(
        h.query_by_label("Save as").is_none(),
        "no Save as behind the dialog"
    );
}

#[test]
fn save_is_disabled_for_a_clean_file() {
    let mut h = harness();
    h.run();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.der");
    std::fs::write(&path, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    h.state_mut().open_path(&path);
    h.run();
    assert!(h.get_by_label("Save").accesskit_node().is_disabled());
    assert!(!h.get_by_label("Save as…").accesskit_node().is_disabled());
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::S);
    h.run();
    assert!(!h.state().modal_open(), "Save on a clean file does nothing");
    // An untitled tab can always be saved.
    h.state_mut().open_bytes("u".into(), vec![0x05, 0x00], None);
    h.run();
    assert!(!h.get_by_label("Save").accesskit_node().is_disabled());
}

fn open_palette(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
    h.run();
    h.run();
}

#[test]
fn palette_opens_with_shortcut() {
    let mut h = harness();
    open_palette(&mut h);
    h.get_by_label("Type a command");
}

#[test]
fn escape_closes_the_palette() {
    let mut h = harness();
    open_palette(&mut h);
    assert!(h.state().modal_open());
    h.key_press(egui::Key::Escape);
    h.run();
    assert!(h.query_by_label("Type a command").is_none());
    assert!(h.state().palette.is_none());
}

#[test]
fn palette_runs_the_highlighted_command_on_enter() {
    let mut h = harness();
    open_palette(&mut h);
    h.get_by_label("Type a command").type_text("about");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert_eq!(h.state().screen, Screen::About);
    assert!(h.state().palette.is_none());
}

#[test]
fn enter_on_a_disabled_command_does_nothing() {
    let mut h = harness();
    open_palette(&mut h);
    h.get_by_label("Type a command").type_text("save as");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(
        h.state().palette.is_some(),
        "Enter on a disabled command leaves the palette as it is"
    );
    assert!(h.state().tabs.is_empty());
}

#[test]
fn shortcuts_do_not_run_behind_the_palette() {
    let mut h = harness();
    open_palette(&mut h);
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::N);
    h.key_press_modifiers(
        egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
        egui::Key::V,
    );
    h.run();
    assert!(h.state().tabs.is_empty());
    assert!(h.state().toasts.is_empty());
}

#[test]
fn command_s_saves_a_dirty_tab_once() {
    let mut h = harness();
    h.run();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.der");
    std::fs::write(&path, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    h.state_mut().open_path(&path);
    h.run();
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "2");
    h.get_by_label("Apply").click();
    h.run();
    assert!(h.state().tabs[0].is_dirty());
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::S);
    h.run();
    h.run();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        vec![0x30, 0x03, 0x02, 0x01, 0x02]
    );
    assert_eq!(
        h.state()
            .toasts
            .iter()
            .filter(|t| t.text.starts_with("Saved"))
            .count(),
        1
    );
}

#[test]
fn settings_theme_change_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.get_by_label("Settings").click();
    h.run();
    // The sidebar has its own Light/Dark switch: use the one in the Settings card, the rightmost.
    h.get_all_by_label("Dark")
        .max_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
        .unwrap()
        .click();
    h.run();
    assert_eq!(h.state().settings.theme, ThemePref::Dark);
    let saved = std::fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains("Dark"), "{saved}");
    h.get_by_label("Show path").click();
    h.run();
    let saved = std::fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(saved.contains("\"show_path\": true"), "{saved}");
}

#[test]
fn about_shows_the_version() {
    let mut h = harness();
    h.run();
    h.state_mut().screen = Screen::About;
    h.run();
    h.get_by_label(&format!("Version {}", env!("CARGO_PKG_VERSION")));
    h.get_by_label("An ASN.1 workbench written in Rust.");
    h.get_by_label("Third-party notices");
}

#[test]
fn command_palette_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
    h.run();
    h.run();
    h.get_by_label("Type a command").type_text("s");
    h.run();
    h.snapshot("command_palette");
}

#[test]
fn about_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    h.state_mut().screen = Screen::About;
    h.run();
    h.run();
    h.snapshot("about");
}

#[test]
fn command_z_in_a_focused_text_field_undoes_the_text_not_the_document() {
    let mut h = harness();
    h.run();
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.run();
    h.get_by_label("INTEGER").click();
    h.run();
    retype(&mut h, "Value", "2");
    h.get_by_label("Apply").click();
    h.run();
    let applied = doc_bytes(&h);
    // Type into the tree search field, then undo: the field's text goes, the document stays.
    h.get_by_label("Search").click();
    h.run();
    h.get_by_label("Search").type_text("abc");
    h.run();
    h.run();
    assert_eq!(h.state().tabs[0].search, "abc");
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Z);
    h.run();
    h.run();
    assert_ne!(
        h.state().tabs[0].search,
        "abc",
        "the field undid its own text"
    );
    assert_eq!(doc_bytes(&h), applied, "the document was not undone");
}

#[test]
fn palette_highlights_the_first_enabled_result_and_arrows_skip_disabled() {
    let mut h = harness();
    open_palette(&mut h);
    h.get_by_label("Type a command").type_text("s");
    h.run();
    h.run();
    // With no tabs Save, Save as are disabled; Schema modules is the first enabled match.
    h.key_press(egui::Key::Enter);
    h.run();
    assert_eq!(
        h.state().screen,
        Screen::Tool(rusty_asn1::app::ToolKind::Modules)
    );

    let mut h = harness();
    open_palette(&mut h);
    h.get_by_label("Type a command").type_text("save");
    h.run();
    h.run();
    h.key_press(egui::Key::ArrowDown);
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h.state().palette.is_some(), "nothing enabled, nothing runs");
    assert_eq!(h.state().screen, Screen::Workbench);
}

#[test]
fn settings_links_to_about() {
    let mut h = harness();
    h.run();
    h.state_mut().screen = Screen::Settings;
    h.run();
    h.get_by_label("About and licences").click();
    h.run();
    assert_eq!(h.state().screen, Screen::About);
}

#[test]
fn paste_text_from_the_tools_screen_shows_the_workbench() {
    let mut h = harness();
    h.state_mut().text_clipboard =
        rusty_asn1::workbench::actions::TextClipboard::Fake(Some("MAMCAQE=".into()));
    h.run();
    h.state_mut().screen = Screen::Tool(rusty_asn1::app::ToolKind::Dump);
    h.run();
    rusty_asn1::commands::run(h.state_mut(), "paste-text");
    h.run();
    assert_eq!(h.state().screen, Screen::Workbench);
    assert_eq!(h.state().tabs.len(), 1);
}

/// Ask the window to close, as the title bar's close button does; returns the viewport commands the app sent
/// over the next few frames.
fn request_quit(h: &mut egui_kittest::Harness<'static, RustyApp>) -> Vec<egui::ViewportCommand> {
    h.input_mut()
        .viewports
        .entry(egui::ViewportId::ROOT)
        .or_default()
        .events
        .push(egui::ViewportEvent::Close);
    step_commands(h)
}

/// Run a few frames, collecting the viewport commands the app sent.
fn step_commands(h: &mut egui_kittest::Harness<'static, RustyApp>) -> Vec<egui::ViewportCommand> {
    let mut commands = Vec::new();
    for _ in 0..4 {
        h.step();
        if let Some(out) = h.output().viewport_output.get(&egui::ViewportId::ROOT) {
            commands.extend(out.commands.iter().cloned());
        }
    }
    commands
}

fn open_private_key(h: &mut egui_kittest::Harness<'static, RustyApp>, edited: bool) {
    h.run();
    let pem = std::fs::read("../assets/samples/PKCS8_EC_PRIVATE.pem").unwrap();
    let dir = tempfile::tempdir().unwrap().keep();
    let path = dir.join("key.pem");
    std::fs::write(&path, pem).unwrap();
    h.state_mut().open_path(&path);
    h.state_mut().tabs[0].dirty_outside_history = edited;
    h.run();
    assert!(h.state().tabs[0].holds_private_key());
}

#[test]
fn quitting_with_an_unsaved_private_key_asks_first() {
    let mut h = harness();
    open_private_key(&mut h, true);
    let commands = request_quit(&mut h);
    assert!(
        commands.contains(&egui::ViewportCommand::CancelClose),
        "{commands:?}"
    );
    assert!(!commands.contains(&egui::ViewportCommand::Close));
    h.get_by_label_contains("Save changes to key.pem");
    assert_eq!(h.state().tabs.len(), 1);
    modal_button(&h, "Don't save").click();
    let commands = step_commands(&mut h);
    assert!(
        commands.contains(&egui::ViewportCommand::Close),
        "{commands:?}"
    );
    assert!(h.state().tabs.is_empty());
}

#[test]
fn cancelling_the_quit_prompt_keeps_the_app_open() {
    let mut h = harness();
    open_private_key(&mut h, true);
    request_quit(&mut h);
    modal_button(&h, "Cancel").click();
    let commands = step_commands(&mut h);
    assert!(
        !commands.contains(&egui::ViewportCommand::Close),
        "{commands:?}"
    );
    assert!(h.query_by_label_contains("Save changes to").is_none());
    assert_eq!(h.state().tabs.len(), 1);
    // Asking again asks again.
    request_quit(&mut h);
    h.get_by_label_contains("Save changes to key.pem");
}

#[test]
fn quitting_with_a_saved_private_key_or_other_unsaved_work_does_not_ask() {
    let mut h = harness();
    open_private_key(&mut h, false);
    h.state_mut()
        .open_bytes("t".into(), vec![0x30, 0x03, 0x02, 0x01, 0x01], None);
    h.state_mut().tabs[1].dirty_outside_history = true;
    h.run();
    let commands = request_quit(&mut h);
    assert!(
        !commands.contains(&egui::ViewportCommand::CancelClose),
        "{commands:?}"
    );
    assert!(h.query_by_label_contains("Save changes to").is_none());
}

#[test]
fn saving_from_the_quit_prompt_writes_the_key_then_quits() {
    let mut h = harness();
    open_private_key(&mut h, true);
    let path = h.state().tabs[0].path.clone().unwrap();
    std::fs::write(&path, "stale").unwrap();
    request_quit(&mut h);
    modal_button(&h, "Save").click();
    let commands = step_commands(&mut h);
    assert!(
        commands.contains(&egui::ViewportCommand::Close),
        "{commands:?}"
    );
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(
        written.starts_with("-----BEGIN PRIVATE KEY-----"),
        "{written}"
    );
}

/// Press a shortcut in a frame of its own; returns the viewport commands the app sent over the next few frames.
/// (`key_press_modifiers` spreads the press over several frames, and only the last frame's output is kept.)
fn shortcut_commands(
    h: &mut egui_kittest::Harness<'static, RustyApp>,
    modifiers: egui::Modifiers,
    key: egui::Key,
) -> Vec<egui::ViewportCommand> {
    h.input_mut().events.push(egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    });
    step_commands(h)
}

#[test]
fn command_q_runs_the_quit_prompt() {
    let mut h = harness();
    open_private_key(&mut h, true);
    let commands = shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::Q);
    assert!(
        commands.contains(&egui::ViewportCommand::Close),
        "{commands:?}"
    );
    assert_eq!(h.state().tabs.len(), 1);
    // egui-winit turns the Close command into a close request, as the title bar's close button does.
    let commands = request_quit(&mut h);
    assert!(
        commands.contains(&egui::ViewportCommand::CancelClose),
        "{commands:?}"
    );
    h.get_by_label_contains("Save changes to key.pem");
    // A second ⌘Q does nothing while the prompt is open.
    let commands = shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::Q);
    assert!(
        !commands.contains(&egui::ViewportCommand::Close),
        "{commands:?}"
    );
    h.get_by_label_contains("Save changes to key.pem");
    assert_eq!(h.state().tabs.len(), 1);
}

#[test]
fn opening_a_file_open_in_a_healthy_tab_and_a_failed_one_focuses_the_healthy_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.der");
    std::fs::write(&path, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    let failed = rusty_asn1::state::SessionTab {
        name: "t.der".into(),
        path: Some(path.clone()),
        unsaved_b64: Some("!!!not base64".into()),
        ..Default::default()
    };
    let healthy = rusty_asn1::state::SessionTab {
        name: "t.der".into(),
        path: Some(path.clone()),
        ..Default::default()
    };
    rusty_asn1::state::save_session(dir.path(), &[failed, healthy]).unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    assert!(h.state().tabs[0].restore_failed.is_some());
    assert!(h.state().tabs[1].doc.is_some());
    h.state_mut().open_path(&path);
    h.run();
    let app = h.state();
    assert_eq!(app.tabs.len(), 2);
    assert_eq!(app.active, Some(1), "the healthy tab is focused");
    assert!(
        app.tabs[0].restore_failed.is_some(),
        "the failed tab is left alone"
    );
}

#[test]
fn opening_the_file_of_a_tab_that_failed_to_restore_reads_it_into_that_tab() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.der");
    std::fs::write(&path, [0x30, 0x03, 0x02, 0x01, 0x01]).unwrap();
    write_session(
        dir.path(),
        rusty_asn1::state::SessionTab {
            name: "t.der".into(),
            path: Some(path.clone()),
            unsaved_b64: Some("!!!not base64".into()),
            ..Default::default()
        },
    );
    let mut h = dir_harness(dir.path().to_path_buf());
    assert!(h.state().tabs[0].restore_failed.is_some());
    h.state_mut().open_path(&path);
    h.run();
    let app = h.state();
    assert_eq!(app.tabs.len(), 1, "replaced in place, not a second tab");
    assert_eq!(app.active, Some(0));
    let tab = &app.tabs[0];
    assert!(tab.restore_failed.is_none());
    assert_eq!(tab.path.as_deref(), Some(path.as_path()));
    assert_eq!(
        tab.doc.as_ref().map(|d| d.bytes().to_vec()),
        Some(vec![0x30, 0x03, 0x02, 0x01, 0x01])
    );
}

/// A chain of SEQUENCEs `depth` deep around a NULL.
fn chain(depth: usize) -> Vec<u8> {
    let mut der = vec![0x05, 0x00];
    for _ in 0..depth {
        let len = der.len();
        let mut hdr = vec![0x30];
        match len {
            0..0x80 => hdr.push(len as u8),
            0x80..0x100 => hdr.extend([0x81, len as u8]),
            0x100..0x10000 => hdr.extend([0x82, (len >> 8) as u8, len as u8]),
            _ => hdr.extend([0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]),
        }
        hdr.extend(der);
        der = hdr;
    }
    der
}

#[test]
fn show_path_on_a_very_deep_file_draws_quickly() {
    let mut h = harness();
    h.state_mut().settings.view.show_path = true;
    h.run();
    h.state_mut()
        .open_bytes("deep.der".into(), chain(50_000), None);
    let tab = &mut h.state_mut().tabs[0];
    let deepest = tab.doc.as_ref().unwrap().tree().count() - 1;
    tab.select(deepest);
    let started = std::time::Instant::now();
    // The deepest rows are on screen: each one's path is 50,000 elements long.
    for _ in 0..10 {
        h.step();
    }
    let elapsed = started.elapsed();
    assert!(elapsed.as_secs_f64() < 2.0, "took {elapsed:?}");
}

#[test]
fn an_untitled_tab_whose_text_never_parsed_asks_before_closing_before_and_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    // Bytes that aren't ASN.1, from Parse as ASN.1 say: the tab's text is all there is of them.
    h.state_mut()
        .open_bytes("blob".into(), b"not ASN.1 at all".to_vec(), None);
    h.run();
    assert!(h.state().tabs[0].doc.is_none());
    h.get_by_label("Close blob").click();
    h.run();
    h.get_by_label_contains("Save changes to blob");
    modal_button(&h, "Cancel").click();
    h.run();
    h.state_mut().save_session_now();
    drop(h);
    // The restored copy asks too.
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    assert_eq!(h.state().tabs[0].input_text, "not ASN.1 at all");
    h.get_by_label("Close blob").click();
    h.run();
    h.get_by_label_contains("Save changes to blob");
}

#[cfg(target_os = "macos")]
#[test]
fn command_m_minimises_the_window() {
    let mut h = harness();
    h.run();
    let commands = shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::M);
    assert!(
        commands.contains(&egui::ViewportCommand::Minimized(true)),
        "{commands:?}"
    );
    // Not behind the palette.
    open_palette(&mut h);
    let commands = shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::M);
    assert!(
        !commands.contains(&egui::ViewportCommand::Minimized(true)),
        "{commands:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn command_h_hides_the_app() {
    use rusty_asn1::commands::AppHider;
    let mut h = harness();
    open_private_key(&mut h, true);
    shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::H);
    assert!(matches!(h.state().hider, AppHider::Fake(1)));
    // Not behind a dialog.
    request_quit(&mut h);
    h.get_by_label_contains("Save changes to key.pem");
    shortcut_commands(&mut h, egui::Modifiers::COMMAND, egui::Key::H);
    assert!(matches!(h.state().hider, AppHider::Fake(1)));
}

/// The session file's entries as JSON.
fn session_json(dir: &std::path::Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join("session.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn an_untitled_tab_of_bytes_that_dont_parse_survives_a_restart_byte_identical() {
    use base64ct::{Base64, Encoding};
    let bytes = vec![
        0xFF, 0xFE, 0x00, 0x80, 0xC3, 0x28, 0x01, 0x02, 0xED, 0xA0, 0x80,
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    h.state_mut().open_bytes("blob".into(), bytes.clone(), None);
    assert!(h.state().tabs[0].doc.is_none());
    h.state_mut().save_session_now();
    let stored = &session_json(dir.path())[0];
    assert!(stored["unsaved_text"].is_null(), "{stored}");
    assert_eq!(
        stored["unparsed_b64"],
        Base64::encode_string(&bytes).as_str()
    );
    drop(h);
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    let tab = &h.state().tabs[0];
    assert_eq!(tab.name, "blob");
    assert!(tab.doc.is_none() && tab.input_error.is_some());
    assert!(tab.is_dirty());
    assert_eq!(tab.input_text, String::from_utf8_lossy(&bytes));
    // Saved again, the bytes are still the same.
    h.state_mut().save_session_now();
    let stored = &session_json(dir.path())[0];
    assert_eq!(
        stored["unparsed_b64"],
        Base64::encode_string(&bytes).as_str()
    );
}

#[test]
fn an_untitled_tab_of_private_key_bytes_that_dont_parse_is_not_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    let mut bytes = b"-----BEGIN PRIVATE KEY-----\n".to_vec();
    bytes.extend([0xFF, 0xFE, 0x00]);
    h.state_mut().open_bytes("key".into(), bytes, None);
    assert!(h.state().tabs[0].holds_private_key());
    h.state_mut().save_session_now();
    assert!(session_json(dir.path()).is_empty());
}

#[test]
fn restored_typed_text_is_saved_rather_than_the_bytes_under_it() {
    let dir = tempfile::tempdir().unwrap();
    write_session(
        dir.path(),
        rusty_asn1::state::SessionTab {
            name: "blob".into(),
            unparsed_b64: Some("//4AgA==".into()),
            unsaved_text: Some("30 zz!".into()),
            ..Default::default()
        },
    );
    let mut h = dir_harness(dir.path().to_path_buf());
    h.run();
    assert_eq!(h.state().tabs[0].input_text, "30 zz!");
    h.state_mut().save_session_now();
    let stored = &session_json(dir.path())[0];
    assert_eq!(stored["unsaved_text"], "30 zz!", "{stored}");
    assert!(stored["unparsed_b64"].is_null(), "{stored}");
}

#[test]
fn settings_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    h.state_mut().screen = Screen::Settings;
    // A fixed folder, so the Data section reads the same on every machine.
    h.state_mut().config_dir = std::path::PathBuf::from("/Users/example/Library/Rusty ASN.1");
    h.run();
    h.run();
    h.snapshot("settings");
}

#[test]
fn malformed_element_keeps_apply_and_revert_in_view() {
    // The smallest window, so the details panel is as cramped as it gets.
    let mut h = egui_kittest::Harness::builder()
        .with_size(egui::vec2(960.0, 600.0))
        .build_eframe(|cc| {
            RustyApp::new_for_test(&cc.egui_ctx, tempfile::tempdir().unwrap().keep())
        });
    h.run();
    // An OCTET STRING that declares 16 bytes with only 1 left in its SEQUENCE.
    let bytes = vec![
        0x30, 0x0B, 0x02, 0x01, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03, 0x04, 0x10, 0x41,
    ];
    h.state_mut().open_bytes("bad.der".into(), bytes, None);
    h.run();
    h.get_by_label_contains("OCTET STRING").click();
    h.run();
    h.run();
    // The error reads as a sentence in the details banner.
    h.get_by_label_contains("Declares 16 bytes, but its parent has 1 left.");
    let window = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(960.0, 600.0));
    for label in ["Apply", "Revert"] {
        let rect = h.get_by_label(label).rect();
        assert!(
            window.contains_rect(rect),
            "{label} at {rect:?} is outside the window"
        );
        // Clear of the status bar at the bottom.
        assert!(
            rect.max.y < 580.0,
            "{label} at {rect:?} is under the status bar"
        );
    }
}

#[test]
fn malformed_details_snapshot() {
    let mut h = harness();
    ensure_dark(&mut h, false);
    let bytes = vec![
        0x30, 0x0B, 0x02, 0x01, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03, 0x04, 0x10, 0x41,
    ];
    h.state_mut().open_bytes("bad.der".into(), bytes, None);
    h.run();
    h.get_by_label_contains("OCTET STRING").click();
    h.run();
    h.hover_at(egui::pos2(900.0, 300.0));
    h.run();
    h.snapshot("malformed_details");
}
