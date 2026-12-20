//! One end-to-end pass over the milestone 1 smoke checklist, driving the real app.

use asn1_core::tree::NodeId;
use egui_kittest::kittest::Queryable;
use rusty_asn1::app::{RustyApp, Screen, ToolKind};
use rusty_asn1::workbench::actions::TextClipboard;
use rusty_asn1::workbench::save::{SaveFormat, save_tab};

type Harness = egui_kittest::Harness<'static, RustyApp>;

fn dir_harness(dir: std::path::PathBuf) -> Harness {
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, dir))
}

fn bytes_of(h: &Harness, tab: usize) -> Vec<u8> {
    h.state().tabs[tab].doc.as_ref().unwrap().bytes().to_vec()
}

fn ancestors_lens(h: &Harness, tab: usize, id: NodeId) -> Vec<usize> {
    let tree = h.state().tabs[tab].doc.as_ref().unwrap().tree();
    let mut out = Vec::new();
    let mut at = tree.node(id).parent;
    while let Some(p) = at {
        out.push(tree.node(p).len());
        at = tree.node(p).parent;
    }
    out
}

#[test]
fn milestone_smoke() {
    let config = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut h = dir_harness(config.path().to_path_buf());
    h.run();

    // 1. Open each embedded sample: no panic, and a tree for each.
    let samples = std::path::Path::new("../assets/samples");
    let mut names: Vec<_> = std::fs::read_dir(samples)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    assert!(names.len() >= 19, "samples are missing");
    for path in &names {
        h.state_mut().open_path(path);
        h.run();
        let tab = h.state().tabs.last().unwrap();
        let doc = tab
            .doc
            .as_ref()
            .unwrap_or_else(|| panic!("{} did not open as a tree", path.display()));
        assert!(
            doc.tree().count() > 0,
            "{} has an empty tree",
            path.display()
        );
    }
    let opened = h.state().tabs.len();
    assert_eq!(opened, names.len());
    while !h.state().tabs.is_empty() {
        h.state_mut().close_tab(0);
    }
    h.run();

    // 2. Paste a PEM certificate into "Input text".
    let cert_text = std::fs::read_to_string(samples.join("Test_MultiBytesTag.crt")).unwrap();
    h.state_mut().text_clipboard = TextClipboard::Fake(Some(cert_text.clone()));
    rusty_asn1::commands::run(h.state_mut(), "paste-text");
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
    assert_eq!(h.state().tabs[0].name, "Pasted text");
    assert_eq!(h.state().tabs[0].input_text, cert_text);
    assert!(
        h.state().tabs[0].doc.is_some(),
        "the pasted certificate should parse"
    );
    h.state_mut().close_tab(0);

    // 3. Edit an extension value through the details editor; lengths and bytes change.
    let original = std::fs::read(samples.join("Test_MultiBytesTag.crt")).unwrap();
    h.state_mut()
        .open_bytes("cert.crt".into(), original.clone(), None);
    h.run();
    let before = bytes_of(&h, 0);
    // The keyUsage extension's extnValue OCTET STRING (03 02 07 80) starts at offset 442.
    let value_node = {
        let tree = h.state().tabs[0].doc.as_ref().unwrap().tree();
        tree.preorder()
            .find(|&id| tree.node(id).start == 442 && tree.node(id).tag.number == 4)
            .expect("keyUsage value")
    };
    let lens_before = ancestors_lens(&h, 0, value_node);
    assert!(!lens_before.is_empty());
    h.state_mut().tabs[0].select(value_node);
    h.run();
    h.get_by_label("Value").click();
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    h.run();
    h.key_press(egui::Key::Backspace);
    h.run();
    h.get_by_label("Value").type_text("03 03 07 80 00");
    h.run();
    h.get_by_label("Apply").click();
    h.run();
    let edited = bytes_of(&h, 0);
    assert_ne!(edited, before);
    assert_eq!(edited.len(), before.len() + 1);
    let lens_after = ancestors_lens(&h, 0, value_node);
    assert_eq!(lens_after.len(), lens_before.len());
    for (a, b) in lens_after.iter().zip(&lens_before) {
        assert!(
            a > b,
            "every ancestor's len should grow: {lens_after:?} vs {lens_before:?}"
        );
    }
    assert!(h.state().tabs[0].is_dirty());

    // 4. Undo, then redo.
    h.get_by_label("Undo").click();
    h.run();
    assert_eq!(bytes_of(&h, 0), before);
    assert!(!h.state().tabs[0].is_dirty());
    h.get_by_label("Redo").click();
    h.run();
    assert_eq!(bytes_of(&h, 0), edited);

    // 5. Save as PEM to a temporary folder and reopen the file.
    let pem_path = scratch.path().join("edited.pem");
    save_tab(
        &mut h.state_mut().tabs[0],
        &pem_path,
        SaveFormat::Pem("CERTIFICATE".into()),
    )
    .unwrap();
    assert!(
        std::fs::read_to_string(&pem_path)
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    // The saved file is already open in tab 0: opening it again focuses that tab.
    h.state_mut().open_path(&pem_path);
    h.run();
    assert_eq!(h.state().tabs.len(), 1);
    assert_eq!(h.state().active, Some(0));
    let reopened = std::fs::read(&pem_path).unwrap();
    h.state_mut()
        .open_bytes("reopened.pem".into(), reopened, None);
    h.run();
    assert_eq!(h.state().tabs.len(), 2);
    assert_eq!(
        bytes_of(&h, 1),
        edited,
        "the reopened PEM holds the edited bytes"
    );
    h.state_mut().close_tab(1);

    // 6. Compare the edited version with the original.
    h.state_mut()
        .open_bytes("original.crt".into(), original, None);
    h.run();
    h.state_mut().screen = Screen::Tool(ToolKind::Compare);
    h.run();
    // One OCTET STRING value was replaced, so the diff has one changed element.
    h.get_by_label("1 difference");

    h.state_mut().screen = Screen::Workbench;
    h.run();

    // 7. Add a user OID; it is written to the config folder.
    h.state_mut().screen = Screen::Tool(ToolKind::OidDictionary);
    h.run();
    h.get_by_label("Add OID").click();
    h.run();
    h.get_by_label("New OID").click();
    h.get_by_label("New OID").type_text("1.2.3.4");
    h.run();
    h.get_by_label("New OID name").click();
    h.get_by_label("New OID name").type_text("smoke test oid");
    h.run();
    h.get_by_label("Add").click();
    h.run();
    h.run();
    assert_eq!(h.state().oids.name("1.2.3.4"), Some("smoke test oid"));
    let saved = std::fs::read_to_string(config.path().join("oids.user.json")).unwrap();
    assert!(saved.contains("smoke test oid"));
    h.state_mut().screen = Screen::Workbench;
    h.run();

    // 8. Toggle the theme.
    let dark = h.ctx.global_style().visuals.dark_mode;
    h.get_by_label(if dark { "Light mode" } else { "Dark mode" })
        .click();
    h.run();
    assert_ne!(h.ctx.global_style().visuals.dark_mode, dark);

    // 9. Quit with an unsaved tab, relaunch on the same config folder, and find it again.
    // Tab 0 was saved in step 5, so change it again to leave it unsaved.
    h.state_mut().tabs[0]
        .doc
        .as_mut()
        .unwrap()
        .set_content(value_node, vec![0x03, 0x02, 0x05, 0xA0])
        .unwrap();
    h.run();
    let unsaved = bytes_of(&h, 0);
    assert!(h.state().tabs[0].is_dirty());
    h.state_mut().save_session_now();
    let mut h2 = dir_harness(config.path().to_path_buf());
    let restored = h2.state();
    assert_eq!(restored.tabs.len(), 2);
    assert_eq!(restored.tabs[0].name, "edited.pem");
    assert!(restored.tabs[0].is_dirty());
    assert_eq!(
        restored.tabs[0].doc.as_ref().unwrap().bytes(),
        unsaved.as_slice()
    );
    // The restored tab still saves as the PEM file it came from.
    assert_eq!(restored.tabs[0].format, asn1_core::input::InputFormat::Pem);
    assert_eq!(restored.tabs[0].pem_labels, vec!["CERTIFICATE".to_owned()]);
    assert_eq!(restored.oids.name("1.2.3.4"), Some("smoke test oid"));
    h2.state_mut().active = Some(0);
    rusty_asn1::commands::run(h2.state_mut(), "save");
    let written = std::fs::read_to_string(&pem_path).unwrap();
    assert!(
        written.starts_with("-----BEGIN CERTIFICATE-----"),
        "{written}"
    );
    assert!(!h2.state().tabs[0].is_dirty());
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/pki-core/tests/data/fixtures")
            .join(name),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn has(h: &Harness, label: &str) -> bool {
    h.query_all_by_label(label).next().is_some()
}

/// The last button with `label`: the document or screen button, not the sidebar item of the same name.
fn click_last(h: &mut Harness, label: &str) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, label)
        .last()
        .unwrap_or_else(|| panic!("no button {label}"))
        .click();
    h.run();
}

#[test]
fn milestone2_smoke() {
    let config = tempfile::tempdir().unwrap();
    let mut h = dir_harness(config.path().to_path_buf());
    h.state_mut().clock = Some(
        chrono::NaiveDate::from_ymd_opt(2026, 6, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc(),
    );
    h.run();

    // 1. Open a bundle, a PKCS#7 file, a CRL and a request: each offers its segment.
    let files = [
        ("bundle.pem", "Certificates"),
        ("chain.p7b", "Certificates"),
        ("int.crl", "CRL"),
        ("req.csr", "Request"),
    ];
    for (name, _) in files {
        h.state_mut().open_bytes(name.into(), fixture(name), None);
        h.run();
    }
    assert_eq!(h.state().tabs.len(), 4);
    for (i, (name, segment)) in files.iter().enumerate() {
        h.state_mut().active = Some(i);
        h.run();
        assert!(
            h.query_all_by_role_and_label(egui::accesskit::Role::Button, segment)
                .next()
                .is_some(),
            "{name} has no {segment} segment"
        );
    }

    // 2. Open in ASN.1 workbench selects the certificate's node.
    h.state_mut().active = Some(1);
    h.run();
    click_last(&mut h, "Certificates");
    h.query_all_by_label("Rusty Test Issuing CA")
        .next()
        .unwrap()
        .click();
    h.run();
    h.get_by_label("Open in ASN.1 workbench").click();
    h.run();
    let extracted = rusty_asn1::pki::extracted(h.state_mut(), 1).unwrap();
    let offset = extracted
        .items
        .iter()
        .find(|i| i.object.display_name() == "Rusty Test Issuing CA")
        .unwrap()
        .offset;
    let tab = &h.state().tabs[1];
    let id = tab.selected_id().expect("a node is selected");
    assert_eq!(tab.doc.as_ref().unwrap().tree().node(id).start, offset);

    // 3. The Certificates screen deduplicates: bundle.pem and chain.p7b hold the same three
    // (the app counts all four tabs as open files).
    // The sidebar item is the first button of that name; the document segment comes later.
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, "Certificates")
        .next()
        .unwrap()
        .click();
    h.run();
    assert_eq!(h.state().screen, Screen::Certificates);
    assert!(has(&h, "3 certificates in 4 open files"));

    // 4. Validate the leaf against root.pem, with the open CRL as revocation evidence.
    let anchor = config.path().join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    h.state_mut().settings.validate.trust = rusty_asn1::state::TrustPref::AnchorFile;
    h.state_mut().settings.validate.anchor_file = Some(anchor);
    h.state_mut().settings.validate.purpose = "tls-server".into();
    h.state_mut().pki.validate.hostname = "api.example.test".into();
    h.query_all_by_label("api.example.test")
        .next()
        .unwrap()
        .click();
    h.run();
    click_last(&mut h, "Validate");
    assert_eq!(h.state().screen, Screen::Validate);
    h.run();
    assert!(has(&h, "Valid"));
    assert!(has(
        &h,
        "Not revoked according to the CRL from Rusty Test Issuing CA issued 2025-06-01."
    ));

    // 5. Far in the future everything has expired.
    h.state_mut().pki.validate.at_now = false;
    h.state_mut().pki.validate.at_text = "2050-01-01".into();
    h.run();
    click_last(&mut h, "Validate");
    assert!(has(&h, "Validation failed"));
    assert!(!has(&h, "Valid"));

    // 6. Export the report.
    let report = config.path().join("report.txt");
    rusty_asn1::pki::validate_view::export_report_to(h.state(), &report).unwrap();
    let text = std::fs::read_to_string(&report).unwrap();
    assert!(text.starts_with("Rusty ASN.1 validation report"), "{text}");

    // 7. Close every tab: the Certificates screen is empty.
    while !h.state().tabs.is_empty() {
        h.state_mut().close_tab(0);
    }
    h.state_mut().screen = Screen::Certificates;
    h.run();
    assert!(has(&h, "No certificates open"));
}
