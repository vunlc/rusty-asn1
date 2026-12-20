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
