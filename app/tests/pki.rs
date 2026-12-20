//! M2 kittest tests: certificate views, the Certificates and Validate screens.

use egui_kittest::kittest::Queryable;
use rusty_asn1::app::{RustyApp, Screen};
use std::sync::Arc;

fn harness() -> egui_kittest::Harness<'static, RustyApp> {
    let dir = tempfile::tempdir().unwrap().keep();
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_eframe(|cc| RustyApp::new_for_test(&cc.egui_ctx, dir))
}

/// A generated fixture from pki-core's test data.
fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/pki-core/tests/data/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn sidebar_has_certificates_and_validate() {
    let mut h = harness();
    h.get_by_label("Certificates").click();
    h.run();
    assert_eq!(h.state().screen, Screen::Certificates);
    h.get_by_label("Validate").click();
    h.run();
    assert_eq!(h.state().screen, Screen::Validate);
    assert!(h.query_by_label("Keys").is_none() && h.query_by_label("Templates").is_none());
}

#[test]
fn extraction_is_cached_per_generation() {
    let mut h = harness();
    h.state_mut()
        .open_bytes("chain.p7b".into(), fixture("chain.p7b"), None);
    let a = rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    let b = rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(a.certificates().count(), 3);
    h.state_mut().tabs[0].doc_changed();
    assert!(!Arc::ptr_eq(
        &a,
        &rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap()
    ));
}

#[test]
fn closed_tabs_leave_the_cache() {
    let mut h = harness();
    h.state_mut()
        .open_bytes("chain.p7b".into(), fixture("chain.p7b"), None);
    rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    assert_eq!(h.state().pki.cache.len(), 1);
    h.state_mut().close_tab(0);
    h.state_mut().new_input_tab();
    assert!(rusty_asn1::pki::extracted(h.state_mut(), 0).is_none());
    assert!(h.state().pki.cache.is_empty());
}

#[test]
fn palette_lists_new_commands() {
    assert!(
        rusty_asn1::commands::filter("valid")
            .iter()
            .any(|c| c.label == "Validate")
    );
    assert!(
        rusty_asn1::commands::filter("certif")
            .iter()
            .any(|c| c.label == "Certificates")
    );
}

#[test]
fn commands_switch_screens_and_export_needs_a_result() {
    let mut h = harness();
    rusty_asn1::commands::run(h.state_mut(), "validate");
    assert_eq!(h.state().screen, Screen::Validate);
    rusty_asn1::commands::run(h.state_mut(), "certificates");
    assert_eq!(h.state().screen, Screen::Certificates);
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));
}

#[test]
fn test_app_is_offline_and_inline() {
    let h = harness();
    assert!(matches!(
        h.state().pki.jobs,
        rusty_asn1::pki::JobRunner::Inline
    ));
    assert!(h.state().pki.roots.load().unwrap().is_empty());
    assert!(h.state().pki.fetcher.get("http://127.0.0.1:1/x").is_err());
}

#[test]
fn inline_job_runs_at_once() {
    let ctx = egui::Context::default();
    let mut job = rusty_asn1::pki::spawn(&rusty_asn1::pki::JobRunner::Inline, &ctx, || 7);
    assert_eq!(job.poll(), Some(7));
    assert_eq!(job.poll(), None);
}

#[test]
fn threaded_job_delivers() {
    let ctx = egui::Context::default();
    let mut job = rusty_asn1::pki::spawn(&rusty_asn1::pki::JobRunner::Threaded, &ctx, || 9);
    let start = std::time::Instant::now();
    loop {
        if let Some(v) = job.poll() {
            assert_eq!(v, 9);
            break;
        }
        assert!(start.elapsed().as_secs() < 5, "the job never finished");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

// ---- Task 15: detail views and the workbench "Certificate" view ----

use rusty_asn1::workbench::TabView;

fn t(date: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
}

fn sample(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../assets/samples")
            .join(name),
    )
    .unwrap()
}

#[test]
fn certificate_view_in_workbench() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("leaf.pem".into(), fixture("leaf.pem"), None);
    h.run();
    h.run();
    if h.ctx.global_style().visuals.dark_mode {
        h.get_by_label("Light mode").click();
        h.run();
    }
    click_segment(&mut h, "Certificate");
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    for label in [
        "api.example.test",
        "EC P-256",
        "ecdsa-with-SHA384",
        "4F:1C:93:0A:7E:22:D1:08",
        "Key usage",
        "critical",
        "Not a CA",
        "Open in ASN.1 workbench",
    ] {
        assert!(
            h.query_all_by_label(label).next().is_some(),
            "missing {label}"
        );
    }
    h.snapshot("cert_detail");
}

#[test]
fn open_in_workbench_selects_the_certificate() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("chain.p7b".into(), fixture("chain.p7b"), None);
    h.run();
    click_segment(&mut h, "Certificates");
    h.run();
    h.query_all_by_label("Rusty Test Issuing CA")
        .next()
        .unwrap()
        .click();
    h.run();
    h.get_by_label("Open in ASN.1 workbench").click();
    h.run();
    let ex = rusty_asn1::pki::extracted(h.state_mut(), 0).unwrap();
    let offset = ex
        .items
        .iter()
        .find(|i| i.object.display_name() == "Rusty Test Issuing CA")
        .unwrap()
        .offset;
    let tab = &h.state().tabs[0];
    assert_eq!(tab.view, TabView::Tree);
    assert_eq!(h.state().screen, Screen::Workbench);
    let id = tab.selected_id().unwrap();
    assert_eq!(tab.doc.as_ref().unwrap().tree().node(id).start, offset);
}

#[test]
fn crl_view_lists_entries() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("int.crl".into(), fixture("int.crl"), None);
    h.run();
    click_segment(&mut h, "CRL");
    h.get_by_label("1 revoked certificate");
    h.get_by_label("key compromise");
}

#[test]
fn pkcs12_view_explains() {
    let mut h = harness();
    h.state_mut()
        .open_bytes("PKCS12.pfx".into(), sample("PKCS12.pfx"), None);
    h.run();
    click_segment(&mut h, "Certificates");
    h.run();
    assert!(
        h.query_all_by_label_contains("password-protected")
            .next()
            .is_some()
    );
}

/// The document view's segment button, not the sidebar item of the same name (the sidebar comes first).
fn click_segment(h: &mut egui_kittest::Harness<'static, RustyApp>, label: &str) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, label)
        .last()
        .unwrap()
        .click();
    h.run();
}

// ---- Task 16: Certificates screen ----

#[test]
fn certificates_screen_lists_open_certs() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("bundle.pem".into(), fixture("bundle.pem"), None);
    h.state_mut()
        .open_bytes("X509.cer".into(), sample("X509.cer"), None);
    h.run();
    click_sidebar(&mut h, "Certificates");
    if h.ctx.global_style().visuals.dark_mode {
        h.get_by_label("Light mode").click();
        h.run();
    }
    h.get_by_label("4 certificates in 2 open files");
    assert!(has(&h, "Rusty Test Root CA"));
    h.get_by_label("100");
    h.query_all_by_label("api.example.test")
        .next()
        .unwrap()
        .click();
    h.run();
    assert!(has(&h, "Open in ASN.1 workbench"));
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("certificates_screen");
}

#[test]
fn filter_narrows_list() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("bundle.pem".into(), fixture("bundle.pem"), None);
    h.run();
    click_sidebar(&mut h, "Certificates");
    let filter = h.get_by_role(egui::accesskit::Role::TextInput);
    filter.click();
    h.run();
    h.get_by_role(egui::accesskit::Role::TextInput)
        .type_text("issuing");
    h.run();
    assert!(has(&h, "Rusty Test Issuing CA"));
    // The filter also matches issuers, so the leaf issued by the Issuing CA stays; the root does not.
    assert!(h.query_by_label("Rusty Test Root CA").is_none());
}

#[test]
fn certificates_empty_state() {
    let mut h = harness();
    click_sidebar(&mut h, "Certificates");
    h.get_by_label("No certificates open");
}

fn has(h: &egui_kittest::Harness<'static, RustyApp>, label: &str) -> bool {
    h.query_all_by_label(label).next().is_some()
}

/// The sidebar item (the first button with that label; a document segment of the same name comes later).
fn click_sidebar(h: &mut egui_kittest::Harness<'static, RustyApp>, label: &str) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, label)
        .next()
        .unwrap()
        .click();
    h.run();
}

// ---- Task 17: Validate screen ----

use pki_core::trust::FixedRoots;
use pki_core::validate::Purpose;
use rusty_asn1::pki::validate_view;
use rusty_asn1::state::TrustPref;

fn light(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.run();
    if h.ctx.global_style().visuals.dark_mode {
        h.get_by_label("Light mode").click();
        h.run();
    }
}

/// The Validate button of the screen's top bar (the sidebar item of the same name comes first).
fn click_validate(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.query_all_by_role_and_label(egui::accesskit::Role::Button, "Validate")
        .last()
        .unwrap()
        .click();
    h.run();
}

/// The self-issued certificate of a bundle.
fn root_of(bytes: &[u8]) -> std::sync::Arc<pki_core::cert::Certificate> {
    let ex = pki_core::source::extract_input(bytes).unwrap();
    ex.certificates()
        .find(|c| c.is_self_issued())
        .unwrap()
        .clone()
}

#[test]
fn validate_fixture_chain_valid() {
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap();
    let anchor = dir.path().join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(t("2026-06-01"));
        validate_view::set_target_from_bytes(app, "bundle.pem".into(), &fixture("bundle.pem"))
            .unwrap();
        app.screen = Screen::Validate;
        app.pki.validate.hostname = "api.example.test".into();
    }
    h.run();
    click_validate(&mut h);
    for label in [
        "Valid",
        "All 3 certificates passed every check. Revocation wasn't checked for 2 of them.",
        "Signature verified",
        "api.example.test matches a DNS name in the SAN.",
    ] {
        assert!(has(&h, label), "missing {label}");
    }
    assert!(h.state().tabs.is_empty());
}

#[test]
fn untrusted_root_then_trust_this_root() {
    let mut h = harness();
    {
        let app = h.state_mut();
        app.settings.validate.purpose = "any".into();
        validate_view::set_target_from_bytes(
            app,
            "PKCS7_Certs.p7b".into(),
            &sample("PKCS7_Certs.p7b"),
        )
        .unwrap();
        app.screen = Screen::Validate;
        app.pki.validate.at_now = false;
        app.pki.validate.at_text = "2019-03-01".into();
    }
    h.run();
    click_validate(&mut h);
    assert!(
        h.query_all_by_label_contains("isn't one of your trust anchors")
            .next()
            .is_some()
    );
    h.get_by_label("Trust this root").click();
    h.run();
    assert!(has(&h, "Valid"));
}

#[test]
fn expired_chain_reports_and_exports() {
    let mut h = harness();
    light(&mut h);
    let root = root_of(&sample("PKCS7_Certs.p7b"));
    {
        let app = h.state_mut();
        app.pki.roots = std::sync::Arc::new(FixedRoots(vec![root]));
        app.settings.validate.purpose = "any".into();
        app.clock = Some(t("2026-12-19"));
        validate_view::set_target_from_bytes(
            app,
            "PKCS7_Certs.p7b".into(),
            &sample("PKCS7_Certs.p7b"),
        )
        .unwrap();
        app.screen = Screen::Validate;
    }
    h.run();
    click_validate(&mut h);
    assert!(has(&h, "Validation failed"));
    assert!(has(&h, "2 of 3 certificates have a problem."));
    let out = tempfile::tempdir().unwrap().keep().join("report.txt");
    validate_view::export_report_to(h.state(), &out).unwrap();
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.starts_with("Rusty ASN.1 validation report\n"));
    assert!(
        text.contains("FAIL         Validity: Expired on 2019-06-15 19:39:54 UTC"),
        "{text}"
    );
    h.hover_at(egui::pos2(1000.0, 780.0));
    h.run();
    h.snapshot("validate_failed");
    h.get_by_label("Dark mode").click();
    h.run();
    h.hover_at(egui::pos2(1000.0, 780.0));
    h.run();
    h.snapshot("validate_failed_dark");
}

#[test]
fn drop_on_validate_sets_target_without_tab() {
    let mut h = harness();
    #[derive(Debug)]
    struct Dropped(Vec<u8>);
    impl egui::DroppedFile for Dropped {
        fn path(&self) -> &std::path::Path {
            std::path::Path::new("leaf.pem")
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            Ok(self.0.clone())
        }
    }
    let file = || -> egui::DroppedFileHandle { std::sync::Arc::new(Dropped(fixture("leaf.pem"))) };
    h.state_mut().screen = Screen::Validate;
    rusty_asn1::workbench::open::handle_dropped_files(h.state_mut(), vec![file()]);
    assert!(h.state().pki.validate.target.is_some());
    assert!(h.state().tabs.is_empty());
    h.state_mut().screen = Screen::Workbench;
    rusty_asn1::workbench::open::handle_dropped_files(h.state_mut(), vec![file()]);
    assert_eq!(h.state().tabs.len(), 1);
}

#[test]
fn no_certificates_to_validate_is_an_error() {
    let mut h = harness();
    let err =
        validate_view::set_target_from_bytes(h.state_mut(), "req.csr".into(), &fixture("req.csr"))
            .unwrap_err();
    assert_eq!(err, "\"req.csr\" has no certificates to validate.");
    let _ = Purpose::Any;
}
