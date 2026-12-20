//! The New certificate and New request panel (Task 12): clicked through with a workspace whose keys and
//! CA are made with the pki-core API.

mod common;

use common::*;
use egui_kittest::kittest::Queryable;
use pki_core::cert::CertRole;
use pki_core::csr::Csr;
use pki_core::ext::GeneralName;
use pki_core::privkey::KeyAlgorithm;
use pki_core::sig::SigOutcome;
use pki_core::spec::subject::{SubjectInput, SubjectRow};
use pki_core::spec::template::{Template, builtin_templates};
use pki_core::store::{CertSource, TrustAnchors};
use pki_core::validate::{
    PolicyInput, Purpose, RevocationMode, ValidationInput, Verdict, validate,
};
use pki_core::workspace::{IssueInput, IssueSubjectKey, ItemId};
use rusty_asn1::workspace::new_item::{self, NewItemMode, NewItemState};
use rusty_asn1::workspace::transfer;

/// Open the combo box named `combo` and click `option` in its list.
fn choose(h: &mut Harness, combo: &str, option: &str) {
    h.get_by_label(combo).click();
    h.run();
    h.query_all_by_label(option)
        .last()
        .unwrap_or_else(|| panic!("no option {option} in {combo}"))
        .click();
    h.run();
}

fn type_into(h: &mut Harness, field: &str, text: &str) {
    h.get_by_label(field).focus();
    h.run();
    h.get_by_label(field).type_text(text);
    h.run();
}

/// Click a Next button and check the panel moved to `step`.
fn next_to(h: &mut Harness, button: &str, step: u8) {
    click_last(h, button);
    assert_eq!(panel(h).step, step, "{:?}", panel(h).error);
}

fn panel(h: &Harness) -> &NewItemState {
    h.state().ws.new_item.as_ref().expect("the panel is open")
}

fn panel_mut(h: &mut Harness) -> &mut NewItemState {
    h.state_mut()
        .ws
        .new_item
        .as_mut()
        .expect("the panel is open")
}

fn toasts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

fn open(h: &mut Harness, mode: NewItemMode) {
    new_item::open(h.state_mut(), mode);
    h.run();
}

/// A workspace with P-256 key `root` and the self-signed CA `Test Root`, made with the pki-core API.
fn with_root(h: &mut Harness) -> (ItemId, ItemId) {
    with_workspace(h);
    let root_key = add_key(h, "root", KeyAlgorithm::P256);
    let now = h.state().now();
    let ca = builtin_templates().remove(0);
    let input = IssueInput {
        name: "Test Root".into(),
        from: IssueSubjectKey::Key(root_key),
        subject: SubjectInput::Rows(vec![SubjectRow::new("CN", "Test Root")]),
        extensions: ca.extensions,
        validity: ca.validity,
        start: now,
        signer: None,
        hash: None,
        serial: None,
    };
    let root = h
        .state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .issue(&input, now)
        .unwrap();
    h.run();
    (root_key, root)
}

fn cert_count(h: &Harness) -> usize {
    h.state().ws.open.as_ref().unwrap().certs.len()
}

#[test]
fn new_self_signed_ca_from_template() {
    let mut h = harness();
    with_workspace(&mut h);
    let root_key = add_key(&mut h, "root", KeyAlgorithm::P256);
    open(&mut h, NewItemMode::Certificate);
    assert!(has(&h, "New certificate"));
    choose(&mut h, "Template", "CA");
    click_last(&mut h, "Apply all");
    assert!(toasts(&h).contains(&"Applied all from CA.".to_string()));
    choose(&mut h, "Key", "root (EC P-256)");
    assert_eq!(panel(&h).key, Some(root_key));
    type_into(&mut h, "Common name", "Test Root");
    assert_eq!(panel(&h).signer, None, "self-signed");
    click_last(&mut h, "Next: extensions");
    assert_eq!(panel(&h).step, 1, "{:?}", panel(&h).error);
    click_last(&mut h, "Next: sign");
    assert_eq!(panel(&h).step, 2, "{:?}", panel(&h).error);
    click_last(&mut h, "Create certificate");

    assert!(h.state().ws.new_item.is_none(), "the panel closes");
    assert!(toasts(&h).contains(&"Created Test Root.".to_string()));
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.certs.len(), 1);
    let w = &ws.certs[0];
    assert_eq!(h.state().pki.certs.selected, Some(w.id.0));
    let cert = &w.cert;
    assert_eq!(cert.role(), CertRole::RootCa);
    assert!(cert.basic_constraints().unwrap().unwrap().ca);
    let ku = cert.key_usage().unwrap().unwrap();
    assert_eq!(ku.labels(), ["Certificate signing", "CRL signing"]);
    let ku_ext = cert
        .extensions
        .iter()
        .find(|e| e.oid == pki_core::oids::KEY_USAGE)
        .unwrap();
    assert!(ku_ext.critical);
    assert_eq!(cert.verify_self_signature(), SigOutcome::Valid);
    assert!(ws.is_trusted(&w.id));
}

#[test]
fn ca_signed_tls_server_with_copycn() {
    let mut h = harness();
    let (_, root) = with_root(&mut h);
    add_key(&mut h, "api", KeyAlgorithm::P256);
    open(&mut h, NewItemMode::Certificate);
    choose(&mut h, "Template", "TLS server");
    click_last(&mut h, "Apply all");
    choose(&mut h, "Key", "api (EC P-256)");
    type_into(&mut h, "Common name", "api.example.test");
    choose(&mut h, "Signed by", "Test Root");
    assert_eq!(panel(&h).signer, Some(root));
    next_to(&mut h, "Next: extensions", 1);
    next_to(&mut h, "Next: sign", 2);
    click_last(&mut h, "Create certificate");
    assert!(
        toasts(&h).contains(&"Created api.example.test.".to_string()),
        "{:?}",
        toasts(&h)
    );

    let now = h.state().now();
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.certs.len(), 2);
    let leaf = ws.certs.iter().find(|c| c.id != root).unwrap().cert.clone();
    assert_eq!(
        leaf.subject_alt_names().unwrap().unwrap(),
        [GeneralName::Dns("api.example.test".into())]
    );
    let anchors = TrustAnchors::new("test", vec![ws.cert(&root).unwrap().cert.clone()]);
    let pool = ws.cert_pool();
    let result = validate(&ValidationInput {
        target: leaf,
        anchors: &anchors,
        sources: vec![&pool as &dyn CertSource],
        crls: Vec::new(),
        ocsp: Vec::new(),
        time: now,
        purpose: Purpose::TlsServer,
        hostname: Some("api.example.test".into()),
        revocation: RevocationMode::Off,
        policy: PolicyInput::default(),
    });
    assert_eq!(result.verdict, Verdict::Valid);
}

fn import_request(h: &mut Harness, path: &std::path::Path) -> ItemId {
    transfer::import_path(h.state_mut(), path);
    h.run();
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(
        ws.requests.len(),
        1,
        "the import succeeded: {:?}",
        toasts(h)
    );
    ws.requests[0].id
}

#[test]
fn from_request_uses_request_subject_and_key() {
    let mut h = harness();
    let (_, root) = with_root(&mut h);
    let csr_id = import_request(&mut h, &fixture_path("req.csr"));
    new_item::open_from_request(h.state_mut(), csr_id);
    h.run();
    assert!(has(&h, "Use the extensions in the request"));
    choose(&mut h, "Signed by", "Test Root");
    next_to(&mut h, "Next: extensions", 1);
    next_to(&mut h, "Next: sign", 2);
    click_last(&mut h, "Create certificate");

    let ws = h.state().ws.open.as_ref().unwrap();
    let csr = ws.csr(&csr_id).unwrap().csr.clone();
    let cert = &ws.certs.iter().find(|c| c.id != root).unwrap().cert;
    assert_eq!(cert.subject.der, csr.subject.der);
    assert_eq!(cert.spki, csr.spki);
    assert!(
        cert.subject_alt_names()
            .unwrap()
            .unwrap()
            .contains(&GeneralName::Dns("req.example.test".into()))
    );
}

#[test]
fn tampered_request_is_refused() {
    let mut h = harness();
    with_root(&mut h);
    let pem = fixture("req.csr");
    let mut der = pki_core::pem::parse_blocks(&pem).unwrap().remove(0).der;
    assert!(Csr::from_der(&der).is_ok());
    *der.last_mut().unwrap() ^= 1; // the signature's last byte
    let bad = Csr::from_der(&der).expect("still a well-formed request");
    assert_ne!(bad.verify_self_signature(), SigOutcome::Valid);
    let path = tempfile::tempdir().unwrap().keep().join("tampered.csr");
    std::fs::write(&path, &der).unwrap();
    let csr_id = import_request(&mut h, &path);

    new_item::open_from_request(h.state_mut(), csr_id);
    h.run();
    choose(&mut h, "Signed by", "Test Root");
    next_to(&mut h, "Next: extensions", 1);
    next_to(&mut h, "Next: sign", 2);
    click_last(&mut h, "Create certificate");
    assert!(has(
        &h,
        "This request's signature doesn't verify, so it can't be signed."
    ));
    assert_eq!(cert_count(&h), 1, "no certificate added");
    assert!(h.state().ws.new_item.is_some(), "the panel stays open");
}

#[test]
fn invalid_input_explained() {
    let mut h = harness();
    with_workspace(&mut h);
    let key = add_key(&mut h, "root", KeyAlgorithm::P256);
    open(&mut h, NewItemMode::Certificate);
    panel_mut(&mut h).key = Some(key);
    panel_mut(&mut h).draft.subject = vec![
        SubjectRow::new("CN", "x.example.test"),
        SubjectRow::new("C", "USA"),
    ];
    h.run();
    click_last(&mut h, "Next: extensions");
    assert!(has(
        &h,
        "Subject: A country (C) is two letters, such as US."
    ));
    assert_eq!(panel(&h).step, 0);

    panel_mut(&mut h).draft.subject.pop();
    h.run();
    click_last(&mut h, "Next: extensions");
    assert_eq!(panel(&h).step, 1);
    let isnt = "Subject alternative names: \"DNX:a\" isn't a name. Start it with DNS:, IP:, email:, \
                URI: or RID:.";
    panel_mut(&mut h).ext_text.san = "DNX:a".into();
    h.run();
    click_last(&mut h, "Next: sign");
    assert!(has(&h, isnt));
    assert_eq!(panel(&h).step, 1);
    assert_eq!(new_item::create(h.state_mut()), None);
    h.run();
    assert!(has(&h, isnt));
    assert_eq!(cert_count(&h), 0, "nothing written");
}

#[test]
fn apply_subject_only() {
    let mut h = harness();
    with_workspace(&mut h);
    let acme = Template {
        name: "Acme".into(),
        subject: vec![SubjectRow::new("O", "Acme")],
        ..Default::default()
    };
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .save_template(&acme, None)
        .unwrap();
    open(&mut h, NewItemMode::Certificate);
    let before = panel(&h).draft.extensions.clone();
    choose(&mut h, "Template", "Acme");
    assert_eq!(
        panel(&h).draft.extensions,
        before,
        "choosing applies nothing"
    );
    click_last(&mut h, "More template actions");
    click_last(&mut h, "Apply subject");
    assert_eq!(panel(&h).draft.subject, [SubjectRow::new("O", "Acme")]);
    assert_eq!(panel(&h).draft.extensions, before);
    assert!(toasts(&h).contains(&"Applied the subject from Acme.".to_string()));
    click_last(&mut h, "More template actions");
    click_last(&mut h, "Apply extensions");
    assert!(toasts(&h).contains(&"Applied the extensions and validity from Acme.".to_string()));

    // T12-3: a template without a subject applies none, and says so.
    choose(&mut h, "Template", "TLS server");
    click_last(&mut h, "More template actions");
    click_last(&mut h, "Apply subject");
    assert_eq!(panel(&h).draft.subject, [SubjectRow::new("O", "Acme")]);
    assert!(toasts(&h).contains(&"TLS server has no subject to apply.".to_string()));
    assert!(!toasts(&h).contains(&"Applied the subject from TLS server.".to_string()));
}

/// T12-4: a template removed while chosen is refused with what to do.
#[test]
fn a_template_gone_says_what_to_do() {
    let mut h = harness();
    with_workspace(&mut h);
    let acme = Template {
        name: "Acme".into(),
        ..Default::default()
    };
    let path = h
        .state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .save_template(&acme, None)
        .unwrap();
    open(&mut h, NewItemMode::Certificate);
    choose(&mut h, "Template", "Acme");
    let ws = h.state_mut().ws.open.as_mut().unwrap();
    ws.delete_template(&path).unwrap();
    h.run();
    click_last(&mut h, "Apply all");
    assert_eq!(
        panel(&h).error.as_deref(),
        Some("This template isn't in the workspace any more. Choose another template.")
    );
}

#[test]
fn new_request_mode_creates_csr() {
    let mut h = harness();
    with_workspace(&mut h);
    add_key(&mut h, "root", KeyAlgorithm::P256);
    open(&mut h, NewItemMode::Request);
    assert!(has(&h, "New request"));
    assert!(!has(&h, "Signed by"));
    assert!(!has(&h, "Start from"));
    choose(&mut h, "Key", "root (EC P-256)");
    type_into(&mut h, "Common name", "req2.example.test");
    next_to(&mut h, "Next: extensions", 1);
    type_into(&mut h, "Subject alternative names", "DNS:req2.example.test");
    click_last(&mut h, "Next: create");
    assert_eq!(panel(&h).step, 2, "{:?}", panel(&h).error);
    click_last(&mut h, "Create request");

    assert!(toasts(&h).contains(&"Created req2.example.test.".to_string()));
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.requests.len(), 1);
    let w = &ws.requests[0];
    assert_eq!(h.state().ws.requests.selected, Some(w.id));
    assert_eq!(w.csr.verify_self_signature(), SigOutcome::Valid);
    let exts = w.csr.requested_extensions().unwrap();
    let san = exts
        .iter()
        .find(|e| e.oid == pki_core::oids::SUBJECT_ALT_NAME)
        .expect("the SAN is requested");
    assert!(
        san.value
            .windows(b"req2.example.test".len())
            .any(|w| w == b"req2.example.test")
    );
}

#[test]
fn new_certificate_subject_snapshot() {
    let mut h = harness();
    light(&mut h);
    with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    h.state_mut().screen = rusty_asn1::app::Screen::Certificates;
    open(&mut h, NewItemMode::Certificate);
    let st = panel_mut(&mut h);
    st.key = Some(key);
    st.draft.subject = vec![
        SubjectRow::new("CN", "api.example.test"),
        SubjectRow::new("O", "Example Corp"),
        SubjectRow::new("C", "US"),
    ];
    h.state_mut().toasts.clear();
    h.run();
    assert_eq!(panel(&h).template.as_deref(), Some("TLS server"));
    h.snapshot("new_certificate_subject");
}

#[test]
fn generate_names_the_key_after_the_common_name() {
    let mut h = harness();
    with_workspace(&mut h);
    open(&mut h, NewItemMode::Certificate);
    type_into(&mut h, "Common name", "gen.example.test");
    click_last(&mut h, "Generate…");
    h.get_by_label("EC P-384").click();
    h.run();
    click_last(&mut h, "Generate");
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.keys.len(), 1);
    let id = ws.keys[0].id;
    assert_eq!(ws.display_name(&id), "gen.example.test");
    assert_eq!(panel(&h).key, Some(id), "the new key is selected");
    assert_eq!(ws.keys[0].kind_label, "EC P-384");
}

#[test]
fn back_and_cancel_write_nothing() {
    let mut h = harness();
    with_workspace(&mut h);
    add_key(&mut h, "root", KeyAlgorithm::P256);
    open(&mut h, NewItemMode::Certificate);
    choose(&mut h, "Key", "root (EC P-256)");
    type_into(&mut h, "Common name", "x.example.test");
    next_to(&mut h, "Next: extensions", 1);
    assert!(has(&h, "DNS:copycn copies the common name."));
    click_last(&mut h, "Back");
    assert_eq!(panel(&h).step, 0);
    assert_eq!(panel(&h).draft.subject[0].value, "x.example.test");
    click_last(&mut h, "Cancel");
    assert!(h.state().ws.new_item.is_none());
    assert_eq!(cert_count(&h), 0);
}

#[test]
fn a_key_generated_for_another_workspace_is_dropped() {
    let mut h = harness();
    with_workspace(&mut h);
    open(&mut h, NewItemMode::Certificate);
    // A result that arrives for a workspace that is no longer the open one writes nothing.
    let job = rusty_asn1::workspace::spawn_key_generation(h.state(), KeyAlgorithm::P256);
    panel_mut(&mut h).generating = Some(job);
    panel_mut(&mut h).generating_for = Some(temp_dir().join("elsewhere"));
    h.run();
    assert!(!panel(&h).busy());
    assert_eq!(h.state().ws.open.as_ref().unwrap().keys.len(), 0);

    // Switching workspaces while a key is generated drops it, and says so.
    let job = rusty_asn1::workspace::spawn_key_generation(h.state(), KeyAlgorithm::P256);
    panel_mut(&mut h).generating = Some(job);
    rusty_asn1::workspace::close(h.state_mut());
    assert!(h.state().ws.new_item.is_none());
    assert!(toasts(&h).contains(
        &"The key that was being generated was dropped because the workspace changed.".into()
    ));
}
