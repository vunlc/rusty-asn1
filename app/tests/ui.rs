use egui_kittest::kittest::Queryable;
use rusty_asn1::app::{RustyApp, Screen};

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
        h.get_by_label(if dark { "Dark mode" } else { "Light mode" }).click();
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
    let label = if before { "Light mode" } else { "Dark mode" };
    h.get_by_label(label).click();
    h.run();
    assert_ne!(h.ctx.global_style().visuals.dark_mode, before);
}
