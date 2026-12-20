//! One end-to-end pass over each milestone's smoke checklist (1, 2 and 3), driving the real app.

mod common;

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

/// Open the combo box `combo` and click `option` in its list.
fn choose(h: &mut Harness, combo: &str, option: &str) {
    h.get_by_role_and_label(egui::accesskit::Role::ComboBox, combo)
        .click();
    h.run();
    h.query_all_by_label(option)
        .last()
        .unwrap_or_else(|| panic!("no option {option} in {combo}"))
        .click();
    h.run();
}

fn type_into(h: &mut Harness, field: &str, text: &str) {
    h.get_by_role_and_label(egui::accesskit::Role::TextInput, field)
        .focus();
    h.run();
    h.get_by_role_and_label(egui::accesskit::Role::TextInput, field)
        .type_text(text);
    h.run();
}

fn toasts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

/// Assert a toast says `text`, then clear the toasts so they don't cover what is clicked next.
fn toasted(h: &mut Harness, text: &str) {
    assert!(
        toasts(h).iter().any(|t| t == text),
        "no toast {text:?} in {:?}",
        toasts(h)
    );
    h.state_mut().toasts.clear();
    h.run();
}

/// Generate a key from the Keys screen's New key panel.
fn new_key(h: &mut Harness, name: &str, kind: &str) {
    common::click_sidebar(h, "Keys");
    click_last(h, "New key");
    type_into(h, "Name", name);
    choose(h, "Type", kind);
    click_last(h, "Generate");
    h.run();
    toasted(h, &format!("Generated {name}."));
}

/// Fill in the New certificate panel from `template` (Apply all) and create the certificate.
fn new_certificate(h: &mut Harness, template: &str, key: &str, cn: &str, signer: Option<&str>) {
    common::click_sidebar(h, "Certificates");
    click_last(h, "New certificate");
    choose(h, "Template", template);
    click_last(h, "Apply all");
    choose(h, "Key", key);
    type_into(h, "Common name", cn);
    if let Some(signer) = signer {
        choose(h, "Signed by", signer);
    }
    click_last(h, "Next: extensions");
    click_last(h, "Next: sign");
    click_last(h, "Create certificate");
    assert!(h.state().ws.new_item.is_none(), "the panel closes");
    toasted(h, &format!("Created {cn}."));
}

/// The open workspace's item named `name`.
fn item(h: &Harness, name: &str) -> pki_core::workspace::ItemId {
    let ws = h.state().ws.open.as_ref().expect("a workspace is open");
    ws.keys
        .iter()
        .map(|k| k.id)
        .chain(ws.certs.iter().map(|c| c.id))
        .chain(ws.requests.iter().map(|r| r.id))
        .find(|id| ws.display_name(id) == name)
        .unwrap_or_else(|| panic!("no item {name}"))
}

/// Select a row of the Certificates list: the leftmost node with `label` (the detail sits right of it).
fn select_cert_row(h: &mut Harness, label: &str) {
    common::click_sidebar(h, "Certificates");
    h.query_all_by_label(label)
        .min_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
        .unwrap_or_else(|| panic!("no row {label}"))
        .click();
    h.run();
}

/// Generate the next CRL of `ca` from the CRLs screen.
fn generate_crl(h: &mut Harness, ca: &str, number: u32) {
    common::click_sidebar(h, "CRLs");
    click_last(h, "Generate CRL…");
    choose(h, "CA", ca);
    click_last(h, "Generate");
    toasted(h, &format!("Generated CRL {number} for {ca}."));
}

/// Import a password-protected PKCS#12 file into the open workspace.
fn import_pfx(h: &mut Harness, path: &std::path::Path, password: &str) {
    rusty_asn1::workspace::transfer::import_path(h.state_mut(), path);
    h.run();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(has(h, &format!("Password for {name}")));
    rusty_asn1::workspace::transfer::submit_password(h.state_mut(), password);
    h.run();
    assert!(!has(h, &format!("Password for {name}")));
}

#[test]
fn milestone3_smoke() {
    use pki_core::validate::{CertBadge, Verdict};
    use rusty_asn1::workspace;
    const PASSWORD: &str = "rusty-test";
    let config = common::temp_dir();
    let home = common::temp_dir();
    let mut h = common::harness_in(config.clone());
    h.state_mut().clock = Some(common::t("2026-06-01"));
    h.run();

    // 1. Create a workspace and dismiss the key notice.
    let first = home.join("smoke");
    assert!(workspace::create_at(h.state_mut(), &first));
    h.state_mut().toasts.clear();
    common::click_sidebar(&mut h, "Keys");
    let notice = "Private keys are stored unencrypted, with file permissions 0600.";
    assert!(has(&h, notice));
    click_last(&mut h, "Got it");
    assert!(!has(&h, notice));
    assert!(h.state().settings.workspaces.key_notice_seen);

    // 2. A root CA on an EC P-384 key, from the CA template.
    new_key(&mut h, "root", "EC P-384");
    new_certificate(&mut h, "CA", "root (EC P-384)", "Smoke Root", None);
    let root = item(&h, "Smoke Root");
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        let cert = &ws.cert(&root).unwrap().cert;
        assert!(cert.basic_constraints().unwrap().unwrap().ca);
        assert_eq!(
            cert.verify_self_signature(),
            pki_core::sig::SigOutcome::Valid
        );
        assert!(ws.is_trusted(&root), "a new self-signed CA is trusted");
    }

    // 3. A TLS server certificate on an EC P-256 key, signed by the root.
    new_key(&mut h, "web", "EC P-256");
    new_certificate(
        &mut h,
        "TLS server",
        "web (EC P-256)",
        "web.example.test",
        Some("Smoke Root"),
    );
    let leaf = item(&h, "web.example.test");
    assert_eq!(
        h.state().ws.open.as_ref().unwrap().issuer_of(&leaf),
        Some(root)
    );

    // 4. A request from the same key.
    common::click_sidebar(&mut h, "Requests");
    click_last(&mut h, "New request");
    choose(&mut h, "Key", "web (EC P-256)");
    type_into(&mut h, "Common name", "web.example.test");
    click_last(&mut h, "Next: extensions");
    click_last(&mut h, "Next: create");
    click_last(&mut h, "Create request");
    toasted(&mut h, "Created web.example.test.");
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        assert_eq!(ws.requests.len(), 1);
        let csr = &ws.requests[0].csr;
        assert_eq!(
            csr.verify_self_signature(),
            pki_core::sig::SigOutcome::Valid
        );
        assert_eq!(
            Some(&csr.spki.der),
            ws.key(&item(&h, "web"))
                .unwrap()
                .spki
                .as_ref()
                .map(|s| &s.der)
        );
    }

    // 5. Import a PKCS#12 file: its key and both certificates.
    import_pfx(&mut h, &common::fixture_path("m3/int.p12"), PASSWORD);
    toasted(&mut h, "Imported 3 items from int.p12.");
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        assert_eq!(ws.keys.len(), 3);
        assert_eq!(ws.certs.len(), 4);
    }

    // 6. Revoke the leaf and publish the revocation in CRL 1.
    select_cert_row(&mut h, "web.example.test");
    click_last(&mut h, "Revoke…");
    choose(&mut h, "Reason", "Key compromise");
    click_last(&mut h, "Revoke");
    toasted(&mut h, "Revoked web.example.test.");
    generate_crl(&mut h, "Smoke Root", 1);
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        let serial = &ws.cert(&leaf).unwrap().cert.serial;
        assert_eq!(ws.crls.len(), 1);
        assert!(
            ws.crls[0].crl.find(serial).is_some(),
            "CRL 1 lists the leaf"
        );
    }

    // 7. Export the leaf as PKCS#12 (the full-strength format) and import it into a second workspace.
    let out = common::temp_dir().join("web.p12");
    workspace::transfer::export_to(
        h.state_mut(),
        leaf,
        pki_core::workspace::ExportFormat::Pkcs12 { legacy: false },
        Some(PASSWORD),
        &out,
    )
    .unwrap();
    h.run();
    toasted(&mut h, "Exported web.example.test to web.p12.");
    let second = home.join("second");
    assert!(workspace::create_at(h.state_mut(), &second));
    h.run();
    import_pfx(&mut h, &out, PASSWORD);
    toasted(&mut h, "Imported 3 items from web.p12.");
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        assert_eq!(ws.root, second);
        assert_eq!(ws.keys.len(), 1);
        assert_eq!(ws.certs.len(), 2, "the leaf and its root");
        assert!(
            ws.key_for_spki(&ws.cert(&leaf).unwrap().cert.spki)
                .is_some(),
            "the key is matched to the leaf"
        );
    }

    // 8. Back to the first workspace, which holds the trusted root and the revocation (PF5).
    assert!(workspace::open_at(h.state_mut(), &first));
    h.run();
    h.state_mut().toasts.clear();
    assert_eq!(h.state().ws.open.as_ref().unwrap().root, first);

    // 9. Validate the leaf with the workspace's CAs: it is revoked.
    let der = {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.cert(&leaf).unwrap().cert.der.clone()
    };
    rusty_asn1::pki::validate_view::set_target_from_bytes(
        h.state_mut(),
        "web.example.test".into(),
        &der,
    )
    .unwrap();
    h.state_mut().settings.validate.purpose = "tls-server".into();
    h.state_mut().pki.validate.hostname = "web.example.test".into();
    common::click_sidebar(&mut h, "Validate");
    choose(&mut h, "Trust", "Workspace CAs");
    assert_eq!(
        h.state().settings.validate.trust,
        rusty_asn1::state::TrustPref::Workspace
    );
    click_last(&mut h, "Validate");
    {
        let result = h.state().pki.validate.result.as_ref().expect("a verdict");
        assert_ne!(result.verdict, Verdict::Valid);
        assert_eq!(result.certs[0].badge(), CertBadge::Revoked);
    }
    assert!(has(&h, "Revoked"));

    // 10. Unrevoke, publish CRL 2, and validate again: valid.
    select_cert_row(&mut h, "web.example.test");
    click_last(&mut h, "Unrevoke");
    click_last(&mut h, "Remove");
    assert!(
        h.state()
            .ws
            .open
            .as_ref()
            .unwrap()
            .revocation(&leaf)
            .is_none()
    );
    h.state_mut().toasts.clear();
    generate_crl(&mut h, "Smoke Root", 2);
    // CRL 1 still lists the leaf, and the validator counts a revocation in any current CRL, so it goes
    // (deleting is confirmed, and permanent).
    common::click_sidebar(&mut h, "CRLs");
    h.query_all_by_label("CRL 1 from Smoke Root")
        .next()
        .expect("CRL 1 is listed")
        .click();
    h.run();
    click_last(&mut h, "Delete…");
    assert!(has(&h, "Delete CRL 1 from Smoke Root?"));
    click_last(&mut h, "Delete");
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        assert_eq!(ws.crls.len(), 1);
        assert_eq!(ws.crls[0].crl.crl_number().as_deref(), Some("2"));
        assert!(ws.crls[0].crl.entries.is_empty());
    }
    common::click_sidebar(&mut h, "Validate");
    click_last(&mut h, "Validate");
    {
        let result = h.state().pki.validate.result.as_ref().expect("a verdict");
        assert_eq!(
            result.verdict,
            Verdict::Valid,
            "{:?}",
            result.certs.iter().map(|c| c.badge()).collect::<Vec<_>>()
        );
    }
    assert!(has(&h, "Valid"));

    // 11. Quit: nothing asks, and neither the session nor the settings hold a key or a password.
    h.input_mut()
        .viewports
        .entry(egui::ViewportId::ROOT)
        .or_default()
        .events
        .push(egui::ViewportEvent::Close);
    let mut commands = Vec::new();
    for _ in 0..4 {
        h.step();
        if let Some(out) = h.output().viewport_output.get(&egui::ViewportId::ROOT) {
            commands.extend(out.commands.iter().cloned());
        }
    }
    assert!(
        !commands.contains(&egui::ViewportCommand::CancelClose),
        "{commands:?}"
    );
    eframe::App::on_exit(h.state_mut());
    for file in ["session.json", "settings.json"] {
        let text =
            std::fs::read_to_string(config.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(!text.contains("PRIVATE KEY"), "{file}: {text}");
        assert!(!text.contains(PASSWORD), "{file}: {text}");
    }
}
