//! The Requests, CRLs and Templates screens (Task 14), clicked through with workspaces made with the
//! pki-core API.

mod common;

use common::*;
use egui_kittest::kittest::Queryable;
use pki_core::crl::RevocationReason;
use pki_core::spec::template::{Template, builtin_templates};
use rusty_asn1::app::Screen;
use rusty_asn1::workspace::new_item::NewItemMode;
use rusty_asn1::workspace::templates_view::TemplateRef;
use rusty_asn1::workspace::transfer;

fn toasts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

fn type_into(h: &mut Harness, field: &str, text: &str) {
    h.get_by_label(field).focus();
    h.run();
    h.get_by_label(field).type_text(text);
    h.run();
}

fn clear_and_type(h: &mut Harness, field: &str, text: &str) {
    h.get_by_label(field).focus();
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    h.key_press(egui::Key::Backspace);
    h.run();
    h.get_by_label(field).type_text(text);
    h.run();
}

#[test]
fn requests_list_and_sign() {
    let mut h = harness();
    with_workspace(&mut h);
    transfer::import_path(h.state_mut(), &fixture_path("req.csr"));
    h.state_mut().screen = Screen::Requests;
    h.run();
    assert_eq!(h.state().ws.open.as_ref().unwrap().requests.len(), 1);
    assert!(has(&h, "Requests"));
    assert!(has(&h, "1 in ws"));
    assert!(has(&h, "req.example.test"));
    assert!(has(&h, "Key"), "the Key column");
    assert!(has(&h, "Signed"), "the Signed column");
    assert_eq!(h.query_all_by_label("–").count(), 2, "no key, not signed");

    h.get_by_label("req.example.test").click();
    h.run();
    let id = h.state().ws.requests.selected.expect("the row is selected");
    assert_eq!(h.state().ws.open.as_ref().unwrap().requests[0].id, id);
    assert!(has(&h, "Delete…"));
    assert!(has(&h, "Export…"));

    click_last(&mut h, "Sign…");
    assert_eq!(h.state().screen, Screen::Certificates);
    let st = h.state().ws.new_item.as_ref().expect("the panel opens");
    assert_eq!(st.mode, NewItemMode::Certificate);
    assert!(st.start_from_request);
    assert_eq!(st.from_csr, Some(id));
    assert!(has(&h, "Certificate request"));
}

#[test]
fn requests_empty_state() {
    let mut h = harness();
    with_workspace(&mut h);
    h.state_mut().screen = Screen::Requests;
    h.run();
    assert!(has(&h, "No requests yet"));
    assert!(has(&h, "Create a request from a key, or import one."));
    click_last(&mut h, "New request");
    assert!(has(&h, "New request"));
    assert_eq!(
        h.state().ws.new_item.as_ref().map(|s| s.mode),
        Some(NewItemMode::Request)
    );
}

#[test]
fn requests_key_and_signed_columns() {
    let mut h = harness();
    let (_, _, leaf_key, _) = with_ca_and_leaf(&mut h);
    // A request for the leaf's own key and subject: the key is here and a certificate answers it.
    let now = h.state().now();
    let ws = h.state_mut().ws.open.as_mut().unwrap();
    let input = pki_core::workspace::RequestInput {
        name: "api.example.test".into(),
        key: leaf_key,
        subject: pki_core::spec::subject::SubjectInput::Rows(vec![
            pki_core::spec::subject::SubjectRow::new("CN", "api.example.test"),
        ]),
        extensions: builtin_templates().remove(1).extensions,
        hash: None,
    };
    ws.create_request(&input, now).unwrap();
    h.state_mut().screen = Screen::Requests;
    h.run();
    assert_eq!(h.query_all_by_label("yes").count(), 2, "Key and Signed");
    assert_eq!(h.query_all_by_label("–").count(), 0);
}

/// The CA `Test Root` with its leaf revoked, on the CRLs screen.
fn revoked_leaf(h: &mut Harness) {
    let (_, _, _, leaf) = with_ca_and_leaf(h);
    let now = h.state().now();
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .revoke(&leaf, RevocationReason::KeyCompromise, now)
        .unwrap();
    h.state_mut().screen = Screen::Crls;
    h.run();
}

#[test]
fn generate_crl_from_panel() {
    let mut h = harness();
    revoked_leaf(&mut h);
    assert!(has(&h, "No CRLs yet"));
    assert!(has(
        &h,
        "Revoke certificates on the Certificates screen, then generate a CRL here."
    ));
    click_last(&mut h, "Generate CRL…");
    let form = h
        .state()
        .ws
        .crls
        .generate
        .as_ref()
        .expect("the panel opens");
    let root = h
        .state()
        .ws
        .open
        .as_ref()
        .unwrap()
        .certs
        .iter()
        .find(|c| c.cert.subject.display() == "CN=Test Root")
        .unwrap()
        .id;
    assert_eq!(form.ca, Some(root), "the CA is preselected");
    assert_eq!(form.days, "30");
    let serial = {
        let ws = h.state().ws.open.as_ref().unwrap();
        let leaf = ws
            .certs
            .iter()
            .find(|c| c.cert.subject.display() == "CN=api.example.test")
            .unwrap();
        leaf.cert
            .serial
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let shown = serial.trim_start_matches('0').to_string();
    assert!(
        h.query_all_by_label_contains(&shown).next().is_some(),
        "the records table shows serial {shown}"
    );
    assert!(has(&h, "api.example.test"), "the certificate's name");
    assert!(has(&h, "Key compromise"));

    // Days 0: the days error, nothing written.
    clear_and_type(&mut h, "Next update in", "0");
    click_last(&mut h, "Generate");
    assert!(has(&h, "Choose a next update between 1 and 3650 days."));
    assert!(h.state().ws.open.as_ref().unwrap().crls.is_empty());

    clear_and_type(&mut h, "Next update in", "30");
    click_last(&mut h, "Generate");
    assert!(
        toasts(&h).contains(&"Generated CRL 1 for Test Root.".to_string()),
        "{:?}",
        toasts(&h)
    );
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.crls.len(), 1);
    assert_eq!(h.state().ws.crls.selected, Some(ws.crls[0].id));
    assert!(h.state().ws.crls.generate.is_none());
    assert!(has(&h, "1 revoked certificate"), "the M2 detail");
    assert!(has(&h, "CRL number"));
}

#[test]
fn generate_crl_not_valid_days_is_refused() {
    let mut h = harness();
    revoked_leaf(&mut h);
    click_last(&mut h, "Generate CRL…");
    clear_and_type(&mut h, "Next update in", "soon");
    click_last(&mut h, "Generate");
    assert!(has(&h, "Choose a next update between 1 and 3650 days."));
    assert!(h.state().ws.open.as_ref().unwrap().crls.is_empty());
}

fn click_label(h: &mut Harness, label: &str) {
    h.get_by_label(label).click();
    h.run();
}

fn editing(h: &Harness) -> &Template {
    &h.state()
        .ws
        .templates
        .editing
        .as_ref()
        .expect("the editor is open")
        .0
}

#[test]
fn duplicate_builtin_and_edit() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    h.state_mut().screen = Screen::Templates;
    h.run();
    for name in ["CA", "TLS server", "TLS client", "Built-in"] {
        assert!(has(&h, name), "{name}");
    }
    click_label(&mut h, "TLS server");
    assert_eq!(
        h.state().ws.templates.selected,
        Some(TemplateRef::BuiltIn("TLS server".into()))
    );
    click_last(&mut h, "Duplicate");
    assert_eq!(editing(&h).name, "TLS server copy");

    click_label(&mut h, "Non-repudiation");
    type_into(&mut h, "Other OIDs", "1.3.6.1.5.5.7.3.17");
    click_last(&mut h, "Save");
    assert!(
        toasts(&h).contains(&"Saved template TLS server copy.".to_string()),
        "{:?} {:?}",
        toasts(&h),
        h.state().ws.templates.error
    );

    let path = dir.join("templates/tls-server-copy.json");
    let t = Template::from_json(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(t.name, "TLS server copy");
    assert!(
        !t.extensions
            .key_usage
            .contains(&pki_core::spec::extensions::KeyUsageBit::NonRepudiation)
    );
    assert!(
        t.extensions
            .extended_key_usage
            .contains(&"1.3.6.1.5.5.7.3.17".to_string())
    );
    assert!(
        t.extensions
            .extended_key_usage
            .contains(&"serverAuth".to_string())
    );
    assert_eq!(
        h.state().ws.templates.selected,
        Some(TemplateRef::User("templates/tls-server-copy.json".into()))
    );

    // It is offered when making a certificate.
    rusty_asn1::workspace::new_item::open(h.state_mut(), NewItemMode::Certificate);
    h.run();
    h.get_by_label("Template").click();
    h.run();
    assert!(has(&h, "TLS server copy"));
}

#[test]
fn template_errors_explained() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    h.state_mut().screen = Screen::Templates;
    h.run();
    click_label(&mut h, "TLS client");
    click_last(&mut h, "Duplicate");
    type_into(&mut h, "Subject alternative names", "DNX:a");
    click_last(&mut h, "Save");
    assert!(
        has(
            &h,
            "Subject alternative names: \"DNX:a\" isn't a name. Start it with DNS:, IP:, email:, \
             URI: or RID:."
        ),
        "{:?}",
        h.state().ws.templates.error
    );
    assert!(
        !dir.join("templates").exists()
            || std::fs::read_dir(dir.join("templates"))
                .unwrap()
                .next()
                .is_none()
    );
    assert!(h.state().ws.open.as_ref().unwrap().templates.is_empty());
}

#[test]
fn new_template_edit_and_delete() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    h.state_mut().screen = Screen::Templates;
    h.run();
    assert!(has(&h, "Templates"));
    assert!(has(&h, "0 in ws"));
    click_last(&mut h, "New template");
    assert_eq!(
        editing(&h).format,
        pki_core::spec::template::TEMPLATE_FORMAT
    );
    // Saving without a name says so.
    click_last(&mut h, "Save");
    assert_eq!(
        h.state().ws.templates.error.as_deref(),
        Some("Enter a name.")
    );
    type_into(&mut h, "Name", "Internal");
    click_last(&mut h, "Save");
    assert!(toasts(&h).contains(&"Saved template Internal.".to_string()));
    assert!(dir.join("templates/internal.json").is_file());
    assert!(has(&h, "1 in ws"));

    click_last(&mut h, "Delete…");
    assert!(has(&h, "Delete Internal?"));
    assert!(dir.join("templates/internal.json").is_file(), "not yet");
    click_last(&mut h, "Delete");
    assert!(!dir.join("templates/internal.json").exists());
    assert!(toasts(&h).contains(&"Deleted Internal.".to_string()));
    assert!(h.state().ws.templates.editing.is_none());
    assert!(h.state().ws.templates.selected.is_none());
}

#[test]
fn builtin_name_is_refused_for_a_user_template() {
    let mut h = harness();
    with_workspace(&mut h);
    h.state_mut().screen = Screen::Templates;
    h.run();
    click_last(&mut h, "New template");
    type_into(&mut h, "Name", "CA");
    click_last(&mut h, "Save");
    assert_eq!(
        h.state().ws.templates.error.as_deref(),
        Some("CA is a built-in template. Choose another name.")
    );
    assert!(h.state().ws.open.as_ref().unwrap().templates.is_empty());
}
