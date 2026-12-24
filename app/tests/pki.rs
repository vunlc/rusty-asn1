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
    assert!(h.query_by_label("Keys").is_some() && h.query_by_label("Templates").is_some());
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
    // No wall-clock bound: a loaded machine may be slow, and a hang is caught by the harness.
    loop {
        if let Some(v) = job.poll() {
            assert_eq!(v, 9);
            break;
        }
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
        h.get_by_label("Light").click();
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
    // The validity dates are not a verdict.
    assert!(
        h.query_all_by_label_contains("Expires in ")
            .next()
            .is_some()
    );
    assert!(h.query_all_by_label_contains("Valid for").next().is_none());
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
        h.get_by_label("Light").click();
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
    assert!(has(&h, "api.example.test"));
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
use rusty_asn1::pki::validate_view;
use rusty_asn1::state::TrustPref;

fn light(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.run();
    if h.ctx.global_style().visuals.dark_mode {
        h.get_by_label("Light").click();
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
    h.get_by_label("Dark").click();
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
}

// ---- Task 18: OS roots in the background, "Fetch online…" ----

use pki_core::fetch::{MapFetcher, OfflineFetcher};

fn validate_screen(h: &mut egui_kittest::Harness<'static, RustyApp>) {
    h.state_mut().screen = Screen::Validate;
    h.run();
}

#[test]
fn os_roots_used_as_anchors() {
    let mut h = harness();
    let root = root_of(&fixture("bundle.pem"));
    {
        let app = h.state_mut();
        app.pki.roots = Arc::new(FixedRoots(vec![root]));
        app.settings.validate.trust = TrustPref::OsRoots;
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(t("2026-06-01"));
        validate_view::set_target_from_bytes(app, "bundle.pem".into(), &fixture("bundle.pem"))
            .unwrap();
    }
    validate_screen(&mut h);
    click_validate(&mut h);
    assert!(has(&h, "Valid"));
    assert!(has(&h, "Trust anchor (OS trust store)"));
}

#[test]
fn os_roots_failure_shows_the_text_and_validates_nothing() {
    struct Broken;
    impl pki_core::trust::RootsProvider for Broken {
        fn load(&self) -> Result<Vec<Arc<pki_core::cert::Certificate>>, String> {
            Err("The trust store is locked.".into())
        }
    }
    let mut h = harness();
    {
        let app = h.state_mut();
        app.pki.roots = Arc::new(Broken);
        app.settings.validate.trust = TrustPref::OsRoots;
        app.clock = Some(t("2026-06-01"));
        validate_view::set_target_from_bytes(app, "bundle.pem".into(), &fixture("bundle.pem"))
            .unwrap();
    }
    validate_screen(&mut h);
    click_validate(&mut h);
    assert!(has(&h, "The trust store is locked."));
    assert!(h.state().pki.validate.result.is_none());
    assert!(!has(&h, "Valid"));
}

fn der_of(file: &str) -> Vec<u8> {
    pki_core::source::extract_input(&fixture(file))
        .unwrap()
        .certificates()
        .next()
        .unwrap()
        .der
        .clone()
}

fn online_harness(
    fetcher: Arc<dyn pki_core::fetch::Fetcher>,
) -> egui_kittest::Harness<'static, RustyApp> {
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.pki.fetcher = fetcher;
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(t("2040-01-01"));
        validate_view::set_target_from_bytes(app, "leaf.pem".into(), &fixture("leaf.pem")).unwrap();
    }
    validate_screen(&mut h);
    click_validate(&mut h);
    h
}

#[test]
fn fetch_online_finds_missing_issuer() {
    let mut get = std::collections::HashMap::new();
    get.insert(
        "http://ca.example.test/int.cer".to_string(),
        der_of("int.pem"),
    );
    let mut post = std::collections::HashMap::new();
    post.insert(
        "http://ocsp.example.test".to_string(),
        fixture("ocsp-good.der"),
    );
    let fetcher = Arc::new(MapFetcher {
        get,
        post,
        ..Default::default()
    });
    let mut h = online_harness(fetcher);
    assert!(
        h.query_all_by_label_contains("No issuer certificate was found")
            .next()
            .is_some()
    );
    assert!(!has(&h, "Valid"));
    // Nothing is fetched until the button is pressed, and the status bar says so.
    assert!(
        h.query_all_by_label_contains("no network used")
            .next()
            .is_some()
    );
    h.get_by_label("Fetch online…").click();
    h.run();
    assert!(has(&h, "Valid"));
    assert!(has(
        &h,
        "Not revoked according to the OCSP responder at http://ocsp.example.test."
    ));
    // Ruling P5: the issuer, two CRLs that answer 404 (int.crl, root.crl) and one OCSP POST.
    let n = h.state().pki.validate.fetched.requests();
    assert_eq!(n, 4);
    assert!(
        h.query_all_by_label_contains(&format!("· {n} network requests"))
            .next()
            .is_some()
    );
    assert!(
        h.query_all_by_label_contains("no network used")
            .next()
            .is_none()
    );
    assert!(has(&h, "Network log"));
}

#[test]
fn offline_fetcher_reports_errors() {
    let mut h = online_harness(Arc::new(OfflineFetcher));
    h.get_by_label("Fetch online…").click();
    h.run();
    assert!(!has(&h, "Valid"));
    assert!(has(&h, "Validation failed"));
    assert_eq!(h.state().pki.validate.fetched.requests(), 0);
    // The log is a collapsing section: open it.
    h.get_by_label("Network log").click();
    h.run();
    assert!(
        h.query_all_by_label_contains("Couldn't connect: network access is turned off.")
            .next()
            .is_some()
    );
    // Nothing was sent, but a fetch was tried: the log says what happened.
    assert!(
        h.query_all_by_label_contains("· no network requests in the last fetch")
            .next()
            .is_some()
    );
}

// ---- Final review fixes ----

/// An app that validated leaf-revoked.pem (plus its intermediate) against root.pem from a dropped
/// file, with no tab open: the verdict is Valid because no CRL is known yet.
fn validated_revoked_leaf() -> egui_kittest::Harness<'static, RustyApp> {
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(t("2026-06-01"));
        let pem = [fixture("leaf-revoked.pem"), fixture("int.pem")].concat();
        validate_view::set_target_from_bytes(app, "server.pem".into(), &pem).unwrap();
        app.pki.validate.hostname = "api.example.test".into();
        app.screen = Screen::Validate;
    }
    h.run();
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(
        h.state().pki.validate.result.as_ref().map(|r| r.verdict),
        Some(pki_core::validate::Verdict::Valid)
    );
    h
}

#[test]
fn a_crl_opened_on_the_workbench_leaves_nothing_to_export() {
    let mut h = validated_revoked_leaf();
    h.state_mut().screen = Screen::Workbench;
    h.state_mut()
        .open_bytes("int.crl".into(), fixture("int.crl"), None);
    h.run();
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));
    let out = tempfile::tempdir().unwrap().keep().join("r.txt");
    assert!(validate_view::export_report_to(h.state(), &out).is_err());
    assert!(!out.exists());
    assert!(h.state().pki.validate.result.is_none());
    // Validating again shows what the CRL says.
    h.state_mut().screen = Screen::Validate;
    validate_view::run(h.state_mut());
    h.run();
    assert_eq!(
        h.state().pki.validate.result.as_ref().map(|r| r.verdict),
        Some(pki_core::validate::Verdict::Invalid)
    );
}

#[test]
fn a_stale_result_is_refused_in_the_same_frame() {
    let mut h = validated_revoked_leaf();
    // No frame runs between the change and the command: the command itself must notice.
    h.state_mut()
        .open_bytes("int.crl".into(), fixture("int.crl"), None);
    assert!(!rusty_asn1::commands::enabled(h.state(), "export-report"));
    let out = tempfile::tempdir().unwrap().keep().join("r.txt");
    assert!(validate_view::export_report_to(h.state(), &out).is_err());
    assert!(!out.exists());
}

/// leaf.pem and int.pem open in tabs, the leaf's tab the target, validated against root.pem: Valid.
fn validated_from_tab() -> egui_kittest::Harness<'static, RustyApp> {
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(t("2026-06-01"));
        app.open_bytes("leaf.pem".into(), fixture("leaf.pem"), None);
        app.open_bytes("int.pem".into(), fixture("int.pem"), None);
        let uid = app.tabs[0].uid;
        validate_view::set_target_from_tab(app, uid, 0).unwrap();
        app.pki.validate.hostname = "api.example.test".into();
        app.screen = Screen::Validate;
    }
    h.run();
    click_validate(&mut h);
    assert_eq!(
        h.state().pki.validate.result.as_ref().map(|r| r.verdict),
        Some(pki_core::validate::Verdict::Valid)
    );
    h
}

/// Put `bytes` (PEM or DER) in the first tab, as an edit would.
fn replace_first_tab(h: &mut egui_kittest::Harness<'static, RustyApp>, bytes: &[u8]) {
    let der = asn1_core::input::decode_input(bytes).unwrap().bytes;
    let tab = &mut h.state_mut().tabs[0];
    tab.doc = Some(asn1_core::document::Document::from_bytes(der).unwrap());
    tab.doc_changed();
}

#[test]
fn a_tab_that_no_longer_holds_a_certificate_is_not_validated() {
    let mut h = validated_from_tab();
    replace_first_tab(&mut h, &fixture("req.csr"));
    h.run();
    assert!(h.state().pki.validate.result.is_none());
    assert!(has(
        &h,
        "Its document has changed; Validate checks it as it is now."
    ));
    click_validate(&mut h);
    assert!(h.state().pki.validate.result.is_none());
    assert!(!has(&h, "Valid"));
    assert!(
        h.query_all_by_label_contains("no longer holds a certificate")
            .next()
            .is_some()
    );
}

#[test]
fn a_closed_target_tab_is_not_validated() {
    let mut h = validated_from_tab();
    h.state_mut().close_tab(0);
    h.run();
    assert!(has(&h, "Its document is no longer open."));
    click_validate(&mut h);
    assert!(h.state().pki.validate.result.is_none());
    assert!(
        h.query_all_by_label_contains("is no longer open")
            .next()
            .is_some()
    );
}

#[test]
fn an_edited_target_tab_is_validated_as_it_is_now() {
    let mut h = validated_from_tab();
    // The tab now holds the intermediate instead of the leaf: that is what gets checked.
    replace_first_tab(&mut h, &fixture("int.pem"));
    h.run();
    click_validate(&mut h);
    let result = h.state().pki.validate.result.as_ref().unwrap();
    assert_eq!(result.certs[0].cert.display_name(), "Rusty Test Issuing CA");
}

#[test]
fn a_validate_click_whose_target_cant_be_set_runs_nothing() {
    let mut h = validated_from_tab();
    h.state_mut().pki.validate.result = None;
    rusty_asn1::pki::handle_action(
        h.state_mut(),
        u64::MAX,
        rusty_asn1::pki::detail::DetailAction::Validate { item: 0 },
    );
    // The previous target is not validated in its place.
    assert!(h.state().pki.validate.result.is_none());
    assert!(!h.state().toasts.is_empty());
}

/// The leaf with a damaged notBefore year: it has the shape of a certificate but can't be read.
fn damaged_leaf() -> Vec<u8> {
    let mut bad = der_of("leaf.pem");
    let pos = bad.windows(2).position(|w| w == [0x17, 0x0d]).unwrap();
    bad[pos + 2] = b'X';
    bad
}

/// A DER bundle of [damaged leaf, intermediate, root].
fn damaged_bundle() -> Vec<u8> {
    [damaged_leaf(), der_of("int.pem"), der_of("root.pem")].concat()
}

const UNREADABLE: &str = "This certificate can't be read";

fn shows(h: &egui_kittest::Harness<'static, RustyApp>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

#[test]
fn validate_says_when_the_bundles_first_certificate_cant_be_read() {
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "any".into();
        app.clock = Some(t("2026-06-01"));
        validate_view::set_target_from_bytes(app, "server.der".into(), &damaged_bundle()).unwrap();
    }
    validate_screen(&mut h);
    assert!(shows(&h, UNREADABLE), "before validating");
    click_validate(&mut h);
    assert!(h.state().pki.validate.result.is_some());
    assert!(shows(&h, UNREADABLE), "next to the result");
}

#[test]
fn a_file_with_only_an_unreadable_certificate_says_why() {
    let mut h = harness();
    let err =
        validate_view::set_target_from_bytes(h.state_mut(), "bad.der".into(), &damaged_leaf())
            .unwrap_err();
    assert!(err.contains(UNREADABLE), "{err}");
    h.state_mut()
        .open_bytes("bad.der".into(), damaged_leaf(), None);
    h.run();
    // The document gets a certificate view, which shows the problem.
    click_segment(&mut h, "Certificates");
    assert!(shows(&h, UNREADABLE));
    let uid = h.state().tabs[0].uid;
    let err = validate_view::set_target_from_tab(h.state_mut(), uid, 0).unwrap_err();
    assert!(err.contains(UNREADABLE), "{err}");
}

#[test]
fn the_certificate_views_show_unreadable_items() {
    let mut h = harness();
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("server.der".into(), damaged_bundle(), None);
    h.run();
    click_segment(&mut h, "Certificates");
    assert!(shows(&h, UNREADABLE), "workbench certificate view");
    click_sidebar(&mut h, "Certificates");
    assert!(has(&h, "Rusty Test Issuing CA"));
    assert!(shows(&h, UNREADABLE), "Certificates screen");
}

#[test]
fn a_dropped_file_name_in_a_toast_is_escaped() {
    #[derive(Debug)]
    struct Gone;
    impl egui::DroppedFile for Gone {
        fn path(&self) -> &std::path::Path {
            std::path::Path::new("no-such-dir/evil\u{202E}txt.pem")
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            Err("it went away".into())
        }
    }
    let mut h = harness();
    h.state_mut().screen = Screen::Validate;
    rusty_asn1::workbench::open::handle_dropped_files(h.state_mut(), vec![Arc::new(Gone)]);
    let text = &h.state().toasts.last().unwrap().text;
    assert!(text.contains(r"evil\E2\80\AEtxt.pem"), "{text}");
    assert!(!text.contains('\u{202E}'), "{text}");
}

#[test]
fn a_root_whose_own_signature_fails_cant_be_trusted_from_its_card() {
    let mut root = der_of("root.pem");
    let last = root.len() - 1;
    root[last] ^= 0x01;
    let bundle = [der_of("leaf.pem"), der_of("int.pem"), root].concat();
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("other.cer");
    std::fs::write(&anchor, sample("X509.cer")).unwrap();
    {
        let app = h.state_mut();
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "any".into();
        app.clock = Some(t("2026-06-01"));
        validate_view::set_target_from_bytes(app, "bundle.der".into(), &bundle).unwrap();
    }
    validate_screen(&mut h);
    click_validate(&mut h);
    let result = h.state().pki.validate.result.as_ref().unwrap();
    let root = result.certs.last().unwrap();
    assert_eq!(root.badge(), pki_core::validate::CertBadge::Untrusted);
    assert!(root.checks.iter().any(|c| {
        c.kind == pki_core::validate::CheckKind::Signature
            && c.status == pki_core::validate::Status::Fail
    }));
    assert!(!has(&h, "Trust this root"));
}

#[test]
fn the_checks_say_which_time_was_used() {
    let h = validated_revoked_leaf();
    assert!(shows(&h, "for TLS server, at 2026-06-01 00:00 UTC"));
    assert!(!shows(&h, "at now"));
}

// ---- Hostile names, end to end ----

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 128 => out.push(n as u8),
        n if n < 256 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

/// A name of one CN (UTF8String), or the empty name.
fn cn_name(cn: Option<&str>) -> Vec<u8> {
    let rdns = cn.map_or_else(Vec::new, |cn| {
        let atv = [tlv(6, &[0x55, 0x04, 0x03]), tlv(12, cn.as_bytes())].concat();
        tlv(0x31, &tlv(0x30, &atv))
    });
    tlv(0x30, &rdns)
}

/// A v3 certificate with the given subject CN and SAN dNSName; its signature is garbage (never
/// checked here except by validation, which fails it).
fn hostile_cert(cn: Option<&str>, dns: Option<&[u8]>) -> Vec<u8> {
    let san = dns.map(|dns| {
        let san = tlv(0x30, &tlv(0x82, dns));
        tlv(0x30, &[tlv(6, &[0x55, 0x1d, 0x11]), tlv(4, &san)].concat())
    });
    cert_with_extension(cn, san)
}

/// `hostile_cert` with any one extension, given as its whole DER element.
fn cert_with_extension(cn: Option<&str>, extension: Option<Vec<u8>>) -> Vec<u8> {
    let spki = pki_core::source::extract_input(&fixture("leaf.pem"))
        .unwrap()
        .certificates()
        .next()
        .unwrap()
        .spki
        .der
        .clone();
    let alg = tlv(
        0x30,
        &tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"450101000000Z")].concat(),
    );
    let mut tbs = [
        tlv(0xa0, &tlv(2, &[2])),
        tlv(2, &[0x11]),
        alg.clone(),
        cn_name(Some("Hostile Issuer")),
        validity,
        cn_name(cn),
        spki,
    ]
    .concat();
    if let Some(ext) = extension {
        tbs.extend(tlv(0xa3, &tlv(0x30, &ext)));
    }
    tlv(
        0x30,
        &[tlv(0x30, &tbs), alg, tlv(3, &[0, 0x30, 0x00])].concat(),
    )
}

/// Whether any text on screen holds a character that must never be shown as it is.
fn shows_raw_controls(h: &egui_kittest::Harness<'static, RustyApp>) -> bool {
    ['\u{202E}', '\u{7}'].iter().any(|c| {
        h.query_all_by_label_contains(&c.to_string())
            .next()
            .is_some()
    })
}

#[test]
fn hostile_names_are_shown_escaped_once() {
    let by_cn = hostile_cert(Some("evil\u{202E}gpj.exe"), None);
    let by_san = hostile_cert(None, Some(b"bad\x07host.test"));
    let mut h = harness();
    light(&mut h);
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("by-cn.der".into(), by_cn.clone(), None);
    h.state_mut().open_bytes("by-san.der".into(), by_san, None);
    click_sidebar(&mut h, "Certificates");
    // The CN, then the SAN it falls back to, each escaped by pki-core and by nothing else.
    assert!(has(&h, r"evil\E2\80\AEgpj.exe"));
    assert!(has(&h, r"bad\07host.test"));
    assert!(!shows(&h, r"\\E2"), "escaped twice");
    assert!(!shows_raw_controls(&h));

    // The Validate screen: the chain card, the checks and a hostile file name.
    {
        let app = h.state_mut();
        app.settings.validate.purpose = "any".into();
        validate_view::set_target_from_bytes(app, "x\u{202E}y.der".into(), &by_cn).unwrap();
    }
    validate_screen(&mut h);
    assert!(has(&h, r"x\E2\80\AEy.der"));
    click_validate(&mut h);
    assert!(h.state().pki.validate.result.is_some());
    assert!(h.query_all_by_label(r"evil\E2\80\AEgpj.exe").count() >= 2);
    assert!(!shows(&h, r"\\E2"), "escaped twice");
    assert!(!shows_raw_controls(&h));
}

// ---- Fix-wave re-review follow-up ----

use pki_core::validate::Verdict;

fn verdict(h: &egui_kittest::Harness<'static, RustyApp>) -> Option<pki_core::validate::Verdict> {
    h.state().pki.validate.result.as_ref().map(|r| r.verdict)
}

fn status(h: &egui_kittest::Harness<'static, RustyApp>) -> String {
    validate_view::status_text(h.state()).unwrap_or_default()
}

#[test]
fn status_bar_never_says_no_network_once_fetched_data_is_used() {
    // N3: a second fetch where everything is still current sends nothing, but
    // the verdict still rests on what the first fetch brought in.
    let mut get = std::collections::HashMap::new();
    get.insert(
        "http://ca.example.test/int.cer".to_string(),
        der_of("int.pem"),
    );
    get.insert(
        "http://crl.example.test/int.crl".to_string(),
        fixture("int.crl"),
    );
    get.insert(
        "http://crl.example.test/root.crl".to_string(),
        fixture("root.crl"),
    );
    let fetcher = Arc::new(MapFetcher {
        get,
        ..Default::default()
    });
    let mut h = online_harness(fetcher);
    assert!(status(&h).ends_with("· no network used"), "{}", status(&h));
    h.get_by_label("Fetch online…").click();
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid));
    assert_eq!(h.state().pki.validate.fetched.requests(), 3);
    assert!(
        status(&h).ends_with("· 3 network requests in the last fetch"),
        "{}",
        status(&h)
    );

    validate_view::fetch_online(h.state_mut());
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid));
    assert_eq!(h.state().pki.validate.fetched.requests(), 0);
    assert!(!h.state().pki.validate.fetched.log.is_empty());
    assert!(
        status(&h).ends_with("· no network requests in the last fetch"),
        "{}",
        status(&h)
    );
    click_validate(&mut h);
    assert!(
        status(&h).ends_with("· no network requests in the last fetch"),
        "{}",
        status(&h)
    );
}

#[test]
fn a_stale_crl_offers_fetch_online() {
    // N4: revocation fails because the fetched CRL has since expired. The
    // button is offered, and a fetch replaces the stale CRL.
    let fetcher = |int_crl: &str| {
        let mut get = std::collections::HashMap::new();
        get.insert(
            "http://ca.example.test/int.cer".to_string(),
            der_of("int.pem"),
        );
        get.insert(
            "http://crl.example.test/int.crl".to_string(),
            fixture(int_crl),
        );
        get.insert(
            "http://crl.example.test/root.crl".to_string(),
            fixture("root.crl"),
        );
        Arc::new(MapFetcher {
            get,
            ..Default::default()
        })
    };
    let mut h = harness();
    let dir = tempfile::tempdir().unwrap().keep();
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, fixture("root.pem")).unwrap();
    {
        let app = h.state_mut();
        app.pki.fetcher = fetcher("int-stale.crl");
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "any".into();
        app.clock = Some(t("2025-07-01"));
        validate_view::set_target_from_bytes(app, "leaf.pem".into(), &fixture("leaf.pem")).unwrap();
    }
    validate_screen(&mut h);
    click_validate(&mut h);
    h.get_by_label("Fetch online…").click();
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid));

    h.state_mut().clock = Some(t("2026-06-01"));
    click_validate(&mut h);
    assert_eq!(verdict(&h), Some(Verdict::Invalid));
    assert!(
        h.query_all_by_label_contains("expired on 2026-01-01")
            .next()
            .is_some()
    );
    h.state_mut().pki.fetcher = fetcher("int.crl");
    h.get_by_label("Fetch online…").click();
    h.run();
    assert_eq!(verdict(&h), Some(Verdict::Valid));
    // The stale int.crl again, and the leaf's OCSP responder (404 here); root.crl is current.
    assert_eq!(h.state().pki.validate.fetched.requests(), 2);
}

// ---- Expanded extension rows ----

const NOTICE: &str = "Certificates are issued under this policy to a CA under the example \
                      hierarchy, to support the CA in issuing certificates to subordinate entities";

/// A certificate whose only extension is a critical certificate policies one with a long user notice.
fn policy_cert() -> Vec<u8> {
    let notice = tlv(0x30, &tlv(12, NOTICE.as_bytes()));
    let id_qt_unotice = tlv(6, &[0x2b, 6, 1, 5, 5, 7, 2, 2]);
    let qualifiers = tlv(0x30, &tlv(0x30, &[id_qt_unotice, notice].concat()));
    let policy = tlv(0x30, &[tlv(6, &[0x2a, 3, 4, 5]), qualifiers].concat());
    let extension = [
        tlv(6, &[0x55, 0x1d, 0x20]),
        tlv(1, &[0xff]),
        tlv(4, &tlv(0x30, &policy)),
    ]
    .concat();
    cert_with_extension(Some("Policy CA"), Some(tlv(0x30, &extension)))
}

fn expanded_policy(size: egui::Vec2) -> egui_kittest::Harness<'static, RustyApp> {
    let mut h = harness();
    h.set_size(size);
    light(&mut h);
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut()
        .open_bytes("policy.der".into(), policy_cert(), None);
    h.run();
    click_segment(&mut h, "Certificate");
    h.get_by_label("Certificate policies").click();
    h.run();
    h.get_by_label("OID 2.5.29.32").scroll_to_me();
    h.run();
    h
}

#[test]
fn an_expanded_extension_gives_its_values_the_pane_width() {
    for size in [egui::vec2(1280.0, 800.0), egui::vec2(960.0, 600.0)] {
        let h = expanded_policy(size);
        let rect = h.get_by_label(&format!("Notice: {NOTICE}")).rect();
        assert!(rect.width() > 300.0, "{size}: {rect}");
        assert!(rect.height() < 80.0, "{size}: {rect}");
        assert!(rect.right() <= size.x, "{size}: {rect}");
    }
}

#[test]
fn an_expanded_critical_extension_says_what_critical_means() {
    let mut h = expanded_policy(egui::vec2(1280.0, 800.0));
    let text =
        "Critical: software that doesn't support this extension must reject the certificate.";
    assert!(has(&h, text));
    // An extension Rusty ASN.1 checks: nothing to warn about.
    assert!(!shows(&h, "Rusty ASN.1 doesn't"));
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("cert_extension_expanded");
}

#[test]
fn a_critical_extension_the_app_doesnt_understand_is_a_warning() {
    let mut h = harness();
    light(&mut h);
    h.state_mut().clock = Some(t("2026-06-01"));
    h.state_mut().open_bytes(
        "leaf.pem".into(),
        fixture("leaf-critical-unknown.pem"),
        None,
    );
    h.run();
    click_segment(&mut h, "Certificate");
    let name = "1.3.6.1.4.1.55555.2";
    h.get_by_label(name).scroll_to_me();
    h.run();
    h.get_by_label(name).click();
    h.run();
    h.get_by_label(&format!("OID {name}")).scroll_to_me();
    h.run();
    assert!(has(
        &h,
        "Rusty ASN.1 doesn't understand this critical extension, so a certificate with it fails validation."
    ));
    h.hover_at(egui::pos2(900.0, 300.0));
    h.run();
    h.snapshot("cert_extension_unknown_critical");
}
