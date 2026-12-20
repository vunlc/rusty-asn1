//! M3 Task 15: the open workspace in validation (its trusted CAs, certificates and CRLs), and re-signing a
//! workbench tab's certificate with a workspace key. The workspace holds the trusted CA `Test Root` and the
//! leaf `api.example.test`, made with the pki-core API, with the clock at 2026-06-01.

mod common;

use common::*;
use egui::accesskit::Role;
use egui_kittest::kittest::{NodeT, Queryable};
use pki_core::cert::Certificate;
use pki_core::crl::RevocationReason;
use pki_core::privkey::KeyAlgorithm;
use pki_core::sig::SigOutcome;
use pki_core::spec::subject::{SubjectInput, SubjectRow};
use pki_core::spec::template::builtin_templates;
use pki_core::validate::{CertBadge, Verdict};
use pki_core::workspace::{IssueInput, IssueSubjectKey, ItemId, SignedData};
use rusty_asn1::app::Screen;
use rusty_asn1::pki::validate_view;
use rusty_asn1::state::{Settings, TrustPref};
use rusty_asn1::workbench::TabView;

const NO_TRUSTED_CA: &str =
    "No workspace CA is trusted yet. Tick \"Trust this CA for validation\" on a CA certificate.";

fn toasts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

fn clear_toasts(h: &mut Harness) {
    h.state_mut().toasts.clear();
    h.run();
}

fn verdict(h: &Harness) -> Option<Verdict> {
    h.state().pki.validate.result.as_ref().map(|r| r.verdict)
}

fn cert_der(h: &Harness, id: &ItemId) -> Vec<u8> {
    h.state()
        .ws
        .open
        .as_ref()
        .unwrap()
        .cert(id)
        .unwrap()
        .cert
        .der
        .clone()
}

/// TLS server for `api.example.test`, validated now.
fn tls_for_api(h: &mut Harness) {
    let app = h.state_mut();
    app.settings.validate.purpose = "tls-server".into();
    app.pki.validate.hostname = "api.example.test".into();
}

/// The Validate screen with the workspace's leaf as the target, trusting the workspace's CAs, and a Valid
/// verdict. Returns `(root, leaf)`.
fn valid_with_workspace_cas(h: &mut Harness) -> (ItemId, ItemId) {
    let (_, root, _, leaf) = with_ca_and_leaf(h);
    light(h);
    let der = cert_der(h, &leaf);
    validate_view::set_target_from_bytes(h.state_mut(), "api.example.test".into(), &der).unwrap();
    click_sidebar(h, "Validate");
    // Workspace CAs is the fourth trust choice, after the three of M2.
    h.get_by_role_and_label(Role::ComboBox, "Trust").click();
    h.run();
    h.query_all_by_label("Workspace CAs")
        .last()
        .expect("a Workspace CAs choice")
        .click();
    h.run();
    assert_eq!(h.state().settings.validate.trust, TrustPref::Workspace);
    tls_for_api(h);
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(verdict(h), Some(Verdict::Valid), "{:?}", toasts(h));
    (root, leaf)
}

#[test]
fn validate_with_workspace_cas() {
    let mut h = harness();
    let (root, _) = valid_with_workspace_cas(&mut h);
    let result = h.state().pki.validate.result.clone().unwrap();
    assert_eq!(result.anchors_label, "workspace CAs");
    assert_eq!(result.certs.len(), 2);
    assert!(result.certs[1].is_anchor);
    clear_toasts(&mut h);

    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .set_trusted(&root, false)
        .unwrap();
    h.run();
    validate_view::run(h.state_mut());
    h.run();
    assert_ne!(verdict(&h), Some(Verdict::Valid));
    assert!(
        toasts(&h).contains(&NO_TRUSTED_CA.to_string()),
        "{:?}",
        toasts(&h)
    );
}

#[test]
fn workspace_trust_without_a_workspace_says_so() {
    let mut h = harness();
    valid_with_workspace_cas(&mut h);
    clear_toasts(&mut h);
    rusty_asn1::workspace::close(h.state_mut());
    h.run();
    assert!(
        h.state().pki.validate.result.is_none(),
        "closing the workspace drops the verdict"
    );
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(verdict(&h), None);
    assert!(
        toasts(&h).contains(&"Open a workspace, or choose other trust anchors.".to_string()),
        "{:?}",
        toasts(&h)
    );
}

fn issue(
    h: &mut Harness,
    name: &str,
    key: ItemId,
    template: &str,
    signer: Option<ItemId>,
) -> ItemId {
    let now = h.state().now();
    let template = builtin_templates()
        .into_iter()
        .find(|t| t.name == template)
        .unwrap();
    let input = IssueInput {
        name: name.into(),
        from: IssueSubjectKey::Key(key),
        subject: SubjectInput::Rows(vec![SubjectRow::new("CN", name)]),
        extensions: template.extensions,
        validity: template.validity,
        start: now,
        signer,
        hash: None,
        serial: None,
    };
    let id = h
        .state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .issue(&input, now)
        .unwrap();
    h.run();
    id
}

#[test]
fn workspace_supplies_intermediates_and_crls() {
    let mut h = harness();
    with_workspace(&mut h);
    let root_key = add_key(&mut h, "root", KeyAlgorithm::P256);
    let sub_key = add_key(&mut h, "sub", KeyAlgorithm::P256);
    let leaf_key = add_key(&mut h, "api", KeyAlgorithm::P256);
    let root = issue(&mut h, "Test Root", root_key, "CA", None);
    let sub = issue(&mut h, "Test Sub CA", sub_key, "CA", Some(root));
    let leaf = issue(
        &mut h,
        "api.example.test",
        leaf_key,
        "TLS server",
        Some(sub),
    );

    // The root, as an anchor file outside the workspace.
    let anchor = temp_dir().join("root.der");
    std::fs::write(&anchor, cert_der(&h, &root)).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
    }
    tls_for_api(&mut h);
    let der = cert_der(&h, &leaf);
    validate_view::set_target_from_bytes(h.state_mut(), "api.pem".into(), &der).unwrap();
    validate_view::run(h.state_mut());
    h.run();
    let result = h.state().pki.validate.result.clone().unwrap();
    assert_eq!(result.verdict, Verdict::Valid, "{:?}", toasts(&h));
    assert_eq!(result.certs.len(), 3);
    assert_eq!(result.certs[1].cert.display_name(), "Test Sub CA");
    assert_eq!(result.certs[1].source, "workspace ws");
    h.state_mut().screen = Screen::Validate;
    h.run();
    assert!(
        has(&h, "built from api.pem and workspace ws"),
        "the chain says where it was built from"
    );

    let now = h.state().now();
    {
        let ws = h.state_mut().ws.open.as_mut().unwrap();
        ws.revoke(&leaf, RevocationReason::KeyCompromise, now)
            .unwrap();
        ws.generate_crl(&sub, 7, None, now).unwrap();
    }
    h.run();
    validate_view::run(h.state_mut());
    h.run();
    let result = h.state().pki.validate.result.clone().unwrap();
    assert_eq!(result.certs[0].badge(), CertBadge::Revoked);
    assert_ne!(result.verdict, Verdict::Valid);
}

/// T15 anti-goal: with Workspace CAs, only the CAs trusted in the workspace anchor, never the OS roots: the
/// workspace's root, untrusted here but in the OS store, doesn't make the leaf valid.
#[test]
fn workspace_cas_exclude_os_roots() {
    let mut h = harness();
    let (root, _) = valid_with_workspace_cas(&mut h);
    let other_key = add_key(&mut h, "other", KeyAlgorithm::P256);
    let other = issue(&mut h, "Other Root", other_key, "CA", None);
    assert!(ws(&mut h).is_trusted(&other), "trusted from the start");
    let root_cert = ws(&mut h).cert(&root).unwrap().cert.clone();
    h.state_mut().pki.roots = std::sync::Arc::new(pki_core::trust::FixedRoots(vec![root_cert]));
    ws(&mut h).set_trusted(&root, false).unwrap();
    h.run();
    clear_toasts(&mut h);
    validate_view::run(h.state_mut());
    h.run();
    let result = h.state().pki.validate.result.clone().expect("a verdict");
    assert_eq!(result.anchors_label, "workspace CAs");
    assert_ne!(result.verdict, Verdict::Valid, "{:?}", toasts(&h));
    assert!(result.certs.iter().all(|c| !c.is_anchor));
    // The same OS store does anchor it when asked for.
    h.state_mut().settings.validate.trust = TrustPref::OsRoots;
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid), "{:?}", toasts(&h));
}

/// T15 anti-goal: a workspace CA that isn't trusted is no anchor, even while another workspace CA is.
#[test]
fn an_untrusted_workspace_ca_is_no_anchor_when_another_is_trusted() {
    let mut h = harness();
    let (root, _) = valid_with_workspace_cas(&mut h);
    let other_key = add_key(&mut h, "other", KeyAlgorithm::P256);
    let other = issue(&mut h, "Other Root", other_key, "CA", None);
    ws(&mut h).set_trusted(&root, false).unwrap();
    h.run();
    let ws_ref = h.state().ws.open.as_ref().unwrap();
    assert!(ws_ref.is_trusted(&other) && !ws_ref.is_trusted(&root));
    assert_eq!(ws_ref.trusted_cas().len(), 1);
    clear_toasts(&mut h);
    validate_view::run(h.state_mut());
    h.run();
    let result = h.state().pki.validate.result.clone().expect("a verdict");
    assert_ne!(result.verdict, Verdict::Valid, "{:?}", toasts(&h));
    assert!(result.certs.iter().all(|c| !c.is_anchor));
    assert!(
        !toasts(&h).contains(&NO_TRUSTED_CA.to_string()),
        "a CA is trusted, so validation ran"
    );
}

fn ws(h: &mut Harness) -> &mut pki_core::workspace::Workspace {
    h.state_mut().ws.open.as_mut().unwrap()
}

/// The leaf's badge after validating it against the workspace's CAs.
fn leaf_badge(h: &mut Harness) -> CertBadge {
    validate_view::run(h.state_mut());
    h.run();
    let result = h.state().pki.validate.result.clone().expect("a verdict");
    let badge = result.certs[0].badge();
    assert_eq!(
        result.verdict == Verdict::Valid,
        badge != CertBadge::Revoked,
        "{badge:?}"
    );
    badge
}

#[test]
fn a_newer_crl_supersedes_an_older_one() {
    let mut h = harness();
    let (root, leaf) = valid_with_workspace_cas(&mut h);
    let now = h.state().now();

    ws(&mut h)
        .revoke(&leaf, RevocationReason::KeyCompromise, now)
        .unwrap();
    ws(&mut h).generate_crl(&root, 7, None, now).unwrap();
    h.run();
    assert_eq!(leaf_badge(&mut h), CertBadge::Revoked, "CRL 1 lists it");

    ws(&mut h).unrevoke(&leaf).unwrap();
    ws(&mut h).generate_crl(&root, 7, None, now).unwrap();
    h.run();
    assert_eq!(h.state().ws.open.as_ref().unwrap().crls.len(), 2);
    assert_ne!(
        leaf_badge(&mut h),
        CertBadge::Revoked,
        "CRL 2 doesn't list it, and CRL 1, still in the workspace, is superseded"
    );
    assert_eq!(verdict(&h), Some(Verdict::Valid));

    ws(&mut h)
        .revoke(&leaf, RevocationReason::Superseded, now)
        .unwrap();
    ws(&mut h).generate_crl(&root, 7, None, now).unwrap();
    h.run();
    assert_eq!(h.state().ws.open.as_ref().unwrap().crls.len(), 3);
    assert_eq!(
        leaf_badge(&mut h),
        CertBadge::Revoked,
        "CRL 3 lists it again"
    );
}

#[test]
fn workspace_change_clears_verdict() {
    let mut h = harness();
    let (root, _) = valid_with_workspace_cas(&mut h);
    assert!(rusty_asn1::commands::enabled(h.state(), "export-report"));
    let now = h.state().now();
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .generate_crl(&root, 7, None, now)
        .unwrap();
    h.run();
    assert!(h.state().pki.validate.result.is_none());
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));

    // A comment is a change too.
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid));
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .set_comment(&root, "changed")
        .unwrap();
    h.run();
    assert!(h.state().pki.validate.result.is_none());
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));
}

/// FW-1: `workspace.json` changed outside the app (a git pull that stops trusting the root) is read on
/// the next rescan, which clears the verdict; validating again uses the new trust.
#[test]
fn outside_workspace_json_edit_clears_verdict() {
    let mut h = harness();
    let (root, _) = valid_with_workspace_cas(&mut h);
    clear_toasts(&mut h);
    let path = ws(&mut h).root.join("workspace.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    meta["trusted"] = serde_json::json!([]);
    std::fs::write(&path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
    rusty_asn1::workspace::rescan(h.state_mut());
    h.run();
    assert!(!ws(&mut h).is_trusted(&root));
    assert!(h.state().pki.validate.result.is_none());
    validate_view::run(h.state_mut());
    h.run();
    assert_ne!(verdict(&h), Some(Verdict::Valid));
    assert!(
        toasts(&h).contains(&NO_TRUSTED_CA.to_string()),
        "{:?}",
        toasts(&h)
    );
}

#[test]
fn reopened_workspace_clears_verdict() {
    let mut h = harness();
    let dir_a = with_workspace(&mut h);
    let (_, root, _, leaf) = with_ca_and_leaf(&mut h);
    let root_file = {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.abs_path(&ws.cert(&root).unwrap().file)
    };
    let dir_b = dir_a.with_file_name("other");
    let open = |h: &mut Harness, dir: &std::path::Path| {
        assert!(rusty_asn1::workspace::open_at(h.state_mut(), dir));
    };
    // A fresh instance of A, validated before anything changes it.
    open(&mut h, &dir_b);
    open(&mut h, &dir_a);
    h.run();
    let der = cert_der(&h, &leaf);
    validate_view::set_target_from_bytes(h.state_mut(), "api.example.test".into(), &der).unwrap();
    h.state_mut().settings.validate.trust = TrustPref::Workspace;
    tls_for_api(&mut h);
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid), "{:?}", toasts(&h));

    // A → B → A within one frame, with A's trusted root gone from disk: the new instance of A counts its
    // generations from the start again, and still the verdict made from the old one is not offered.
    open(&mut h, &dir_b);
    std::fs::remove_file(&root_file).unwrap();
    open(&mut h, &dir_a);
    assert!(!validate_view::has_result(h.state()));
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));
    h.run();
    assert!(h.state().pki.validate.result.is_none());
}

#[test]
fn old_settings_load() {
    let dir = temp_dir();
    std::fs::write(
        dir.join("settings.json"),
        r#"{"theme":"Light","recent":[],"validate":{"purpose":"email","trust":"Both","anchor_file":"/a.pem"}}"#,
    )
    .unwrap();
    let h = harness_in(dir.clone());
    assert_eq!(h.state().settings.validate.trust, TrustPref::Both);
    assert_eq!(h.state().settings.validate.purpose, "email");

    let mut settings = Settings::load(&dir);
    settings.validate.trust = TrustPref::Workspace;
    settings.save(&dir).unwrap();
    let text = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert!(text.contains(r#""trust": "Workspace""#), "{text}");
    assert_eq!(Settings::load(&dir).validate.trust, TrustPref::Workspace);
}

/// The DER of the tab's document.
fn tab_bytes(h: &Harness) -> Vec<u8> {
    h.state().tabs[0].doc.as_ref().unwrap().bytes().to_vec()
}

fn tab_signature(h: &Harness) -> SigOutcome {
    Certificate::from_der(&tab_bytes(h))
        .unwrap()
        .verify_self_signature()
}

#[test]
fn resign_edited_certificate() {
    let mut h = harness();
    let (_, root, _, _) = with_ca_and_leaf(&mut h);
    light(&mut h);
    let path = {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.abs_path(&ws.cert(&root).unwrap().file)
    };
    {
        let ws = h.state().ws.open.as_ref().unwrap();
        assert_eq!(
            ws.display_name(&ws.keys[0].id),
            "api",
            "the workspace lists api before root, so the popup's order is its own"
        );
    }
    h.state_mut().open_path(&path);
    h.state_mut().tabs[0].view = TabView::Pki;
    h.run();
    clear_toasts(&mut h);
    assert!(
        has(&h, "Re-sign with workspace key…"),
        "an unedited certificate can be re-signed too"
    );

    // One byte of the subject's CN (the second "Test Root"; the issuer's comes first).
    {
        let tab = &mut h.state_mut().tabs[0];
        let doc = tab.doc.as_mut().unwrap();
        let cn = doc
            .tree()
            .preorder()
            .filter(|&id| doc.content_bytes(id) == b"Test Root")
            .last()
            .unwrap();
        assert!(doc.set_content(cn, b"Uest Root".to_vec()).unwrap());
        tab.doc_changed();
    }
    h.run();
    assert_eq!(tab_signature(&h), SigOutcome::Invalid);
    let edited = tab_bytes(&h);

    click_last(&mut h, "Re-sign with workspace key…");
    assert!(has(
        &h,
        "Signs the certificate again with the key you choose. Its contents stay as they are; Undo puts \
         the old signature back."
    ));
    let keys: Vec<String> = h
        .query_all_by_role(Role::Button)
        .filter_map(|n| n.accesskit_node().label())
        .filter(|l| l.ends_with("(EC P-256)"))
        .collect();
    assert_eq!(
        keys,
        ["root (EC P-256)", "api (EC P-256)"],
        "the certificate's own key first"
    );
    click_last(&mut h, "root (EC P-256)");
    assert_eq!(tab_signature(&h), SigOutcome::Valid);
    let tab = &h.state().tabs[0];
    assert!(tab.doc.as_ref().unwrap().is_dirty());
    assert!(
        toasts(&h).contains(&"Re-signed with root.".to_string()),
        "{:?}",
        toasts(&h)
    );
    let cert = Certificate::from_der(&tab_bytes(&h)).unwrap();
    assert_eq!(cert.display_name(), "Uest Root", "the TBS is kept");

    rusty_asn1::commands::run(h.state_mut(), "undo");
    h.run();
    assert_eq!(tab_bytes(&h), edited);

    // The command opens the same popup for the active tab.
    assert!(rusty_asn1::commands::enabled(h.state(), "resign"));
    rusty_asn1::commands::run(h.state_mut(), "resign");
    h.run();
    assert!(has(&h, "root (EC P-256)"));
    click_last(&mut h, "Cancel");
    assert!(!has(&h, "root (EC P-256)"));

    rusty_asn1::workspace::close(h.state_mut());
    h.run();
    assert!(!has(&h, "Re-sign with workspace key…"));
    assert!(!rusty_asn1::commands::enabled(h.state(), "resign"));
}

#[test]
fn resign_a_crl_with_its_issuers_key() {
    let mut h = harness();
    let (_, root, _, _) = with_ca_and_leaf(&mut h);
    light(&mut h);
    let now = h.state().now();
    let path = {
        let ws = h.state_mut().ws.open.as_mut().unwrap();
        let crl = ws.generate_crl(&root, 7, None, now).unwrap();
        ws.abs_path(&ws.crl(&crl).unwrap().file)
    };
    h.state_mut().open_path(&path);
    h.state_mut().tabs[0].view = TabView::Pki;
    h.run();
    clear_toasts(&mut h);
    click_last(&mut h, "Re-sign with workspace key…");
    assert!(has(
        &h,
        "Signs the CRL again with the key you choose. Its contents stay as they are; Undo puts the old \
         signature back."
    ));
    let keys: Vec<String> = h
        .query_all_by_role(Role::Button)
        .filter_map(|n| n.accesskit_node().label())
        .filter(|l| l.ends_with("(EC P-256)"))
        .collect();
    assert_eq!(keys.first().map(String::as_str), Some("root (EC P-256)"));
    click_last(&mut h, "root (EC P-256)");
    assert!(
        toasts(&h).contains(&"Re-signed with root.".to_string()),
        "{:?}",
        toasts(&h)
    );
    let crl = pki_core::crl::Crl::from_der(&tab_bytes(&h)).unwrap();
    let ws = h.state().ws.open.as_ref().unwrap();
    let root_spki = &ws.cert(&root).unwrap().cert.spki;
    assert!(SignedData::of_crl(&crl).verified_by(root_spki));
}
