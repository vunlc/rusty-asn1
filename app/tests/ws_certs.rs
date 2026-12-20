//! M3 Task 13: workspace certificates on the Certificates screen, with a workspace whose CA `Test Root` and
//! leaf `api.example.test` are made with the pki-core API.

mod common;

use common::*;
use egui::accesskit::Role;
use egui_kittest::kittest::Queryable;
use pki_core::store::{CertSource, TrustAnchors};
use pki_core::validate::{
    CertBadge, PolicyInput, Purpose, RevocationMode, ValidationInput, validate,
};
use pki_core::workspace::ItemId;
use rusty_asn1::app::Screen;
use rusty_asn1::workbench::TabView;

/// The Certificates screen of a workspace holding `Test Root` and `api.example.test`.
fn certificates(h: &mut Harness) -> (std::path::PathBuf, ItemId, ItemId) {
    let dir = with_workspace(h);
    let (_, root, _, leaf) = with_ca_and_leaf(h);
    light(h);
    click_sidebar(h, "Certificates");
    clear_toasts(h);
    (dir, root, leaf)
}

/// The toasts spread over the window and would take the clicks.
fn clear_toasts(h: &mut Harness) {
    h.state_mut().toasts.clear();
    h.run();
}

fn toasts(h: &Harness) -> Vec<String> {
    h.state().toasts.iter().map(|t| t.text.clone()).collect()
}

/// The list row with `label`: the leftmost node of that name (the detail sits right of the list).
fn row_left(h: &Harness, label: &str) -> f32 {
    h.query_all_by_label(label)
        .map(|n| n.rect().min.x)
        .fold(f32::MAX, f32::min)
}

fn select_row(h: &mut Harness, label: &str) {
    let node = h
        .query_all_by_label(label)
        .min_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
        .unwrap_or_else(|| panic!("no row {label}"));
    node.click();
    h.run();
}

fn choose(h: &mut Harness, combo: &str, option: &str) {
    h.get_by_role_and_label(Role::ComboBox, combo).click();
    h.run();
    h.query_all_by_label(option)
        .last()
        .unwrap_or_else(|| panic!("no option {option} in {combo}"))
        .click();
    h.run();
}

fn detail_shown(h: &Harness) -> bool {
    has(h, "Open in ASN.1 workbench")
}

#[test]
fn workspace_certs_listed_with_open_files() {
    let mut h = harness();
    certificates(&mut h);
    assert!(
        has(&h, "2 in ws"),
        "the subtitle counts the workspace's certificates"
    );
    assert!(has(&h, "New certificate"));
    assert!(has(&h, "Import"));
    h.state_mut()
        .open_bytes("X509.cer".into(), sample("X509.cer"), None);
    click_sidebar(&mut h, "Certificates");
    assert!(has(&h, "2 in ws, 1 from open files"));
    assert!(has(&h, "Test Root"));
    assert!(has(&h, "api.example.test"));
    assert!(has(&h, "100"));
    assert!(
        row_left(&h, "api.example.test") > row_left(&h, "Test Root") + 10.0,
        "the leaf is nested under the root"
    );
}

#[test]
fn revoke_then_crl_marks_leaf_revoked() {
    let mut h = harness();
    let (_, root, leaf) = certificates(&mut h);
    select_row(&mut h, "api.example.test");
    click_last(&mut h, "Revoke…");
    assert!(has(
        &h,
        "The revocation takes effect for others when you generate a new CRL for Test Root."
    ));
    choose(&mut h, "Reason", "Key compromise");
    click_last(&mut h, "Revoke");
    assert!(
        toasts(&h).contains(&"Revoked api.example.test.".to_string()),
        "{:?}",
        toasts(&h)
    );
    assert!(has(&h, "Revoked"), "the row has the Revoked pill");
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.revocation(&leaf).unwrap().reason, "keyCompromise");

    let now = h.state().now();
    let ws = h.state_mut().ws.open.as_mut().unwrap();
    ws.generate_crl(&root, 7, None, now).unwrap();
    let anchors = TrustAnchors::new("workspace", ws.trusted_cas());
    let pool = ws.cert_pool();
    let input = ValidationInput {
        target: ws.cert(&leaf).unwrap().cert.clone(),
        anchors: &anchors,
        sources: vec![&pool as &dyn CertSource],
        crls: ws.crl_list(),
        ocsp: Vec::new(),
        time: now + chrono::Duration::hours(1),
        purpose: Purpose::TlsServer,
        hostname: None,
        revocation: RevocationMode::Require,
        policy: PolicyInput::default(),
    };
    let result = validate(&input);
    assert_eq!(result.certs[0].badge(), CertBadge::Revoked);
}

#[test]
fn renew_keeps_key_and_subject() {
    let mut h = harness();
    let (_, _, leaf) = certificates(&mut h);
    select_row(&mut h, "api.example.test");
    click_last(&mut h, "Renew…");
    click_last(&mut h, "Renew");
    assert!(
        toasts(&h).contains(
            &"Renewed api.example.test. The new certificate is api.example.test (renewed)."
                .to_string()
        ),
        "{:?}",
        toasts(&h)
    );
    let ws = h.state().ws.open.as_ref().unwrap();
    let old = ws.cert(&leaf).unwrap().cert.clone();
    let renewed = ws
        .certs
        .iter()
        .find(|c| ws.display_name(&c.id) == "api.example.test (renewed)")
        .expect("the renewed certificate");
    assert_eq!(renewed.cert.spki.der, old.spki.der);
    assert_eq!(renewed.cert.subject.der, old.subject.der);
    assert_ne!(renewed.cert.serial, old.serial);
    assert_eq!(h.state().pki.certs.selected, Some(renewed.id.0));
    assert!(has(&h, "api.example.test (renewed)"));
}

fn trusted_in_file(dir: &std::path::Path, id: &ItemId) -> bool {
    let text = std::fs::read_to_string(dir.join("workspace.json")).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    json["trusted"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(id.hex().as_str())))
}

#[test]
fn trust_toggle_saved() {
    let mut h = harness();
    let (dir, root, _) = certificates(&mut h);
    assert!(
        trusted_in_file(&dir, &root),
        "a new self-signed CA is trusted"
    );
    select_row(&mut h, "Test Root");
    h.get_by_role_and_label(Role::CheckBox, "Trust this CA for validation")
        .click();
    h.run();
    assert!(!trusted_in_file(&dir, &root));
    h.get_by_role_and_label(Role::CheckBox, "Trust this CA for validation")
        .click();
    h.run();
    assert!(trusted_in_file(&dir, &root));
}

#[test]
fn trust_is_offered_for_ca_certificates_only() {
    let mut h = harness();
    certificates(&mut h);
    select_row(&mut h, "api.example.test");
    assert!(!has(&h, "Trust this CA for validation"));
    assert!(has(&h, "Issued by Test Root"));
    assert!(has(&h, "Key: api"));
}

#[test]
fn selection_survives_list_change() {
    let mut h = harness();
    let (_, root, leaf) = certificates(&mut h);
    // A certificate of an open file, which must not take the leaf's place once the leaf is gone.
    h.state_mut()
        .open_bytes("X509.cer".into(), sample("X509.cer"), None);
    click_sidebar(&mut h, "Certificates");
    select_row(&mut h, "api.example.test");
    assert_eq!(h.state().pki.certs.selected, Some(leaf.0));
    let file_of = |h: &Harness, id: &ItemId| {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.abs_path(&ws.cert(id).unwrap().file)
    };

    std::fs::remove_file(file_of(&h, &root)).unwrap();
    rusty_asn1::workspace::rescan(h.state_mut());
    h.run();
    assert!(!has(&h, "Test Root"));
    assert!(detail_shown(&h));
    assert!(
        h.query_all_by_label("api.example.test").count() >= 2,
        "the row and the detail's title"
    );

    std::fs::remove_file(file_of(&h, &leaf)).unwrap();
    rusty_asn1::workspace::rescan(h.state_mut());
    h.run();
    assert!(!has(&h, "api.example.test"));
    assert!(
        has(&h, "100"),
        "the open file's certificate is still listed"
    );
    assert!(
        !detail_shown(&h),
        "no other certificate is shown in its place"
    );
}

#[test]
fn open_workspace_cert_in_workbench() {
    let mut h = harness();
    let (_, _, leaf) = certificates(&mut h);
    select_row(&mut h, "api.example.test");
    click_last(&mut h, "Open in ASN.1 workbench");
    let path = {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.abs_path(&ws.cert(&leaf).unwrap().file)
    };
    let app = h.state();
    assert_eq!(app.screen, Screen::Workbench);
    let tab = &app.tabs[app.active.expect("a tab is active")];
    assert_eq!(
        std::fs::canonicalize(tab.path.as_deref().unwrap()).unwrap(),
        std::fs::canonicalize(&path).unwrap()
    );
    assert_eq!(tab.view, TabView::Tree);
    let id = tab.selected_id().unwrap();
    assert_eq!(tab.doc.as_ref().unwrap().tree().node(id).start, 0);
}

#[test]
fn unrevoke_asks_then_removes_the_revocation() {
    let mut h = harness();
    let (_, _, leaf) = certificates(&mut h);
    let now = h.state().now();
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .revoke(&leaf, pki_core::crl::RevocationReason::Superseded, now)
        .unwrap();
    h.run();
    select_row(&mut h, "api.example.test");
    assert!(has(&h, "Revoked on 2026-06-01 (Superseded)"));
    click_last(&mut h, "Unrevoke");
    assert!(has(&h, "Remove the revocation of api.example.test?"));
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
    assert!(!has(&h, "Revoked"));
}

#[test]
fn rename_saves_the_name() {
    let mut h = harness();
    let (_, _, leaf) = certificates(&mut h);
    select_row(&mut h, "api.example.test");
    let field = h.get_by_role_and_label(Role::TextInput, "Name");
    field.focus();
    h.run();
    h.get_by_role_and_label(Role::TextInput, "Name")
        .type_text(" v2");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.display_name(&leaf), "api.example.test v2");
}

/// New 1: the field holds the raw name, so a backslash (as in a Windows friendlyName) isn't escaped again on
/// each edit; and focus leaving an unchanged name saves nothing (T11).
#[test]
fn rename_keeps_a_backslash_and_skips_an_unchanged_name() {
    let mut h = harness();
    let (_, _, leaf) = certificates(&mut h);
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .set_name(&leaf, "DOMAIN\\user")
        .unwrap();
    h.run();
    // Shown escaped in the list.
    select_row(&mut h, "DOMAIN\\\\user");
    let edit = |h: &mut Harness, typed: &str| {
        h.get_by_role_and_label(Role::TextInput, "Name").focus();
        h.run();
        if !typed.is_empty() {
            h.get_by_role_and_label(Role::TextInput, "Name")
                .type_text(typed);
            h.run();
        }
        h.key_press(egui::Key::Enter);
        h.run();
    };
    let generation = h.state().ws.open.as_ref().unwrap().generation;
    edit(&mut h, "");
    assert_eq!(
        h.state().ws.open.as_ref().unwrap().generation,
        generation,
        "nothing saved"
    );
    edit(&mut h, " v2");
    assert_eq!(
        h.state().ws.open.as_ref().unwrap().display_name(&leaf),
        "DOMAIN\\user v2"
    );
    edit(&mut h, "3");
    assert_eq!(
        h.state().ws.open.as_ref().unwrap().display_name(&leaf),
        "DOMAIN\\user v23"
    );
}

/// New 7: a Revoke, Renew or Unrevoke dialog opened in workspace A is gone after switching to B.
#[test]
fn certificate_dialogs_close_when_the_workspace_changes() {
    let mut h = harness();
    let (dir_a, _, leaf) = certificates(&mut h);
    let dir_b = dir_a.with_file_name("other");
    select_row(&mut h, "api.example.test");
    click_last(&mut h, "Revoke…");
    assert!(h.state().pki.certs.revoke.is_some());
    h.state_mut().pki.certs.unrevoke = Some(leaf);
    assert!(rusty_asn1::workspace::open_at(h.state_mut(), &dir_b));
    h.run();
    let certs = &h.state().pki.certs;
    assert!(certs.revoke.is_none() && certs.renew.is_none() && certs.unrevoke.is_none());
    assert!(!has(&h, "Revoke api.example.test"));

    assert!(rusty_asn1::workspace::open_at(h.state_mut(), &dir_a));
    click_sidebar(&mut h, "Certificates");
    clear_toasts(&mut h);
    select_row(&mut h, "api.example.test");
    click_last(&mut h, "Renew…");
    assert!(h.state().pki.certs.renew.is_some());
    rusty_asn1::workspace::close(h.state_mut());
    h.run();
    assert!(h.state().pki.certs.renew.is_none());
}

#[test]
fn reopened_workspace_shows_what_is_on_disk() {
    let mut h = harness();
    let dir_a = with_workspace(&mut h);
    let (root_key, _, _, _) = with_ca_and_leaf(&mut h);
    let key_file = {
        let ws = h.state().ws.open.as_ref().unwrap();
        ws.abs_path(&ws.key(&root_key).unwrap().file)
    };
    let dir_b = dir_a.with_file_name("other");
    let open = |h: &mut Harness, dir: &std::path::Path| {
        assert!(rusty_asn1::workspace::open_at(h.state_mut(), dir));
        h.run();
    };
    // A fresh instance of A, as after any reopen.
    open(&mut h, &dir_b);
    open(&mut h, &dir_a);
    light(&mut h);
    click_sidebar(&mut h, "Certificates");
    clear_toasts(&mut h);
    select_row(&mut h, "Test Root");
    assert!(has(&h, "Key: root"));

    // Away from the screen, switch to B, change A on disk, and reopen A.
    click_sidebar(&mut h, "Keys");
    open(&mut h, &dir_b);
    std::fs::remove_file(&key_file).unwrap();
    open(&mut h, &dir_a);
    click_sidebar(&mut h, "Certificates");
    clear_toasts(&mut h);
    select_row(&mut h, "Test Root");
    assert!(
        !has(&h, "Key: root"),
        "the list from before the reopen is not reused"
    );
    assert!(has(&h, "Key: not in this workspace"));
}
