//! M3 Task 11: the Keys screen.

mod common;

use common::*;
use egui::accesskit::Role;
use egui_kittest::kittest::{NodeT, Queryable};
use pki_core::privkey::{KeyAlgorithm, PrivateKey};
use rusty_asn1::app::Screen;
use rusty_asn1::workspace::{self, keys_view};

fn type_into(h: &mut Harness, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).click();
    h.run();
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    h.run();
}

fn last_toast(h: &Harness) -> String {
    h.state()
        .toasts
        .last()
        .map(|t| t.text.clone())
        .unwrap_or_default()
}

fn keys_screen(h: &mut Harness) {
    click_sidebar(h, "Keys");
    // The one-time notice would shift the layout of every test.
    h.state_mut().settings.workspaces.key_notice_seen = true;
    clear_toasts(h);
}

/// The toast about the new workspace spreads over the middle of the window and would take the clicks.
fn clear_toasts(h: &mut Harness) {
    h.state_mut().toasts.clear();
    h.run();
}

#[test]
fn generate_key_from_panel() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    light(&mut h);
    keys_screen(&mut h);
    assert!(has(&h, "No keys yet"));
    click_last(&mut h, "New key");
    assert!(has(&h, "Generate"));
    type_into(&mut h, "Name", "api");
    h.get_by_role_and_label(Role::ComboBox, "Type").click();
    h.run();
    h.get_by_label("EC P-256").click();
    h.run();
    click_last(&mut h, "Generate");
    h.run();
    assert_eq!(last_toast(&h), "Generated api.");
    assert!(has(&h, "api"));
    assert!(has(&h, "EC"));
    assert!(has(&h, "P-256"));
    assert!(!has(&h, "Generate"), "the panel closed");
    let file = dir.join("keys/api.pem");
    assert!(file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(has(&h, "0600"));
    }
    assert!(has(&h, "Permissions"));
    assert!(has(&h, "PKCS#8 PEM"));
}

#[test]
fn name_is_required() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    keys_screen(&mut h);
    click_last(&mut h, "New key");
    click_last(&mut h, "Generate");
    assert!(has(&h, "Enter a name."));
    assert_eq!(std::fs::read_dir(dir.join("keys")).unwrap().count(), 0);
    assert!(h.state().ws.keys.generating.is_none());
}

#[test]
fn used_by_counts() {
    let mut h = harness();
    let (_root_key, _root, leaf_key, _leaf) = with_ca_and_leaf(&mut h);
    keys_screen(&mut h);
    assert!(has(&h, "1 certificate"));
    h.state_mut().ws.keys.selected = Some(leaf_key);
    h.run();
    assert!(has(&h, "Used by"));
    assert!(
        h.query_all_by_label("api.example.test").count() >= 1,
        "the detail lists the certificate"
    );
}

#[test]
fn verify_only_and_locked_pills() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    keys_screen(&mut h);
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::copy(fixture_path("m3/dsa2048.key"), dir.join("keys/dsa2048.key")).unwrap();
    let enc = dir.join("keys/p256-enc-aes256.key");
    std::fs::copy(fixture_path("m3/p256-enc-aes256.key"), &enc).unwrap();
    let before = std::fs::read(&enc).unwrap();
    workspace::rescan(h.state_mut());
    clear_toasts(&mut h);
    assert!(has(&h, "verify only"));
    assert!(has(&h, "locked"));
    let id = {
        let ws = h.state().ws.open.as_ref().unwrap();
        keys_view::rows(ws, "")
            .into_iter()
            .find(|id| ws.display_name(id) == "p256-enc-aes256")
            .unwrap()
    };
    h.state_mut().ws.keys.selected = Some(id);
    h.run();
    click_last(&mut h, "Unlock…");
    assert!(h.state().modal_open());
    h.get_by_role_and_label(Role::PasswordInput, "Password")
        .click();
    h.run();
    h.get_by_role_and_label(Role::PasswordInput, "Password")
        .type_text("rusty-test");
    h.run();
    click_last(&mut h, "Unlock");
    assert_eq!(last_toast(&h), "Unlocked p256-enc-aes256 for this session.");
    assert!(!has(&h, "locked"));
    assert!(has(&h, "verify only"));
    assert_eq!(std::fs::read(&enc).unwrap(), before);
}

#[test]
fn filter_keys() {
    let mut h = harness();
    with_workspace(&mut h);
    add_key(&mut h, "api", KeyAlgorithm::P256);
    add_key(&mut h, "mail", KeyAlgorithm::P256);
    keys_screen(&mut h);
    assert!(has(&h, "api") && has(&h, "mail"));
    type_into(&mut h, "Filter keys", "mai");
    assert!(has(&h, "mail"));
    assert!(!has(&h, "api"));
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(keys_view::rows(ws, "mai").len(), 1);
    assert_eq!(keys_view::rows(ws, "p-256").len(), 2, "matches the type");
    assert_eq!(keys_view::rows(ws, "").len(), 2);
}

#[test]
fn rows_are_sorted_by_name_ignoring_case() {
    let mut h = harness();
    with_workspace(&mut h);
    add_key(&mut h, "beta", KeyAlgorithm::P256);
    add_key(&mut h, "Alpha", KeyAlgorithm::P256);
    add_key(&mut h, "gamma", KeyAlgorithm::P256);
    let ws = h.state().ws.open.as_ref().unwrap();
    let names: Vec<String> = keys_view::rows(ws, "")
        .iter()
        .map(|id| ws.display_name(id))
        .collect();
    assert_eq!(names, ["Alpha", "beta", "gamma"]);
}

#[test]
fn used_by_links_switch_screen() {
    let mut h = harness();
    let (_root_key, _root, leaf_key, _leaf) = with_ca_and_leaf(&mut h);
    keys_screen(&mut h);
    h.state_mut().ws.keys.selected = Some(leaf_key);
    h.run();
    h.get_by_label("api.example.test").click();
    h.run();
    assert_eq!(h.state().screen, Screen::Certificates);
}

/// A key from the generated fixtures, so the snapshot's fingerprints don't change between runs.
fn add_fixture_key(h: &mut Harness, name: &str, fixture_name: &str) -> pki_core::workspace::ItemId {
    let now = h.state().now();
    let pem = fixture(fixture_name);
    let blocks = pki_core::pem::parse_blocks(&pem).unwrap();
    let key = PrivateKey::from_pem_block(&blocks[0]).unwrap().key;
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .add_key(name, key, now)
        .unwrap()
}

#[test]
fn keys_screen_snapshot() {
    let mut h = harness();
    with_workspace(&mut h);
    light(&mut h);
    add_fixture_key(&mut h, "example-root-ca", "m3/rsa2048.key");
    let api = add_fixture_key(&mut h, "api.example.com", "m3/p256.key");
    add_fixture_key(&mut h, "intranet.example.com", "m3/ed25519.key");
    click_sidebar(&mut h, "Keys");
    clear_toasts(&mut h);
    h.state_mut().ws.keys.selected = Some(api);
    h.state_mut()
        .ws
        .open
        .as_mut()
        .unwrap()
        .set_comment(&api, "Rotated Feb 2026")
        .unwrap();
    h.run();
    h.hover_at(egui::pos2(900.0, 700.0));
    h.run();
    h.snapshot("keys_screen");
}

#[test]
fn generation_finishing_after_a_switch_writes_nothing() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    keys_screen(&mut h);
    keys_view::open_new_key(h.state_mut());
    h.state_mut().ws.keys.new_key.as_mut().unwrap().name = "late".into();
    keys_view::generate(h.state_mut());
    workspace::close(h.state_mut());
    h.run();
    assert!(
        last_toast(&h).starts_with("The key that was being generated was dropped"),
        "{}",
        last_toast(&h)
    );
    assert!(workspace::open_at(h.state_mut(), &dir));
    h.run();
    assert_eq!(std::fs::read_dir(dir.join("keys")).unwrap().count(), 0);
}

#[test]
fn locked_key_cannot_be_exported_before_unlock() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    keys_screen(&mut h);
    std::fs::copy(
        fixture_path("m3/p256-enc-aes256.key"),
        dir.join("keys/p256-enc-aes256.key"),
    )
    .unwrap();
    workspace::rescan(h.state_mut());
    clear_toasts(&mut h);
    let id = h.state().ws.open.as_ref().unwrap().keys[0].id;
    h.state_mut().ws.keys.selected = Some(id);
    h.run();
    assert!(h.get_by_label("Export…").accesskit_node().is_disabled());
    assert!(has(&h, "Unlock…"));
}

/// New 3: unlocking runs the key derivation as a job, on another thread as in the app; the prompt waits for
/// it, and a wrong password says so.
#[test]
fn unlock_runs_as_a_job() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    keys_screen(&mut h);
    std::fs::copy(
        fixture_path("m3/p256-enc-aes256.key"),
        dir.join("keys/p256-enc-aes256.key"),
    )
    .unwrap();
    workspace::rescan(h.state_mut());
    clear_toasts(&mut h);
    let id = h.state().ws.open.as_ref().unwrap().keys[0].id;
    h.state_mut().ws.keys.selected = Some(id);
    h.state_mut().pki.jobs = rusty_asn1::pki::JobRunner::Threaded;
    h.run();
    click_last(&mut h, "Unlock…");
    let attempt = |h: &mut Harness, password: &str| {
        let field = h.get_by_role_and_label(Role::PasswordInput, "Password");
        field.click();
        h.run();
        for _ in 0..8 {
            h.key_press(egui::Key::Backspace);
        }
        h.get_by_role_and_label(Role::PasswordInput, "Password")
            .type_text(password);
        h.run();
        h.query_all_by_label("Unlock").last().unwrap().click();
        // The spinner turns until the job has finished: then the prompt closes, or says what went wrong.
        h.step();
        for _ in 0..500 {
            h.step();
            if !has(h, "Unlocking…") {
                break;
            }
            assert!(
                h.query_all_by_label("Unlock")
                    .last()
                    .unwrap()
                    .accesskit_node()
                    .is_disabled(),
                "busy"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        h.run();
    };
    attempt(&mut h, "nope");
    assert!(h.state().ws.keys.modal_open(), "still asking");
    assert!(matches!(
        h.state().ws.open.as_ref().unwrap().keys[0].state,
        pki_core::workspace::KeyState::Locked
    ));
    let wrong = pki_core::privkey::KeyError::WrongPassword.to_string();
    assert!(has(&h, &wrong), "{wrong}");

    attempt(&mut h, "rusty-test");
    assert_eq!(last_toast(&h), "Unlocked p256-enc-aes256 for this session.");
    assert!(!h.state().ws.keys.modal_open());
    assert!(matches!(
        h.state().ws.open.as_ref().unwrap().keys[0].state,
        pki_core::workspace::KeyState::Ready(_)
    ));
}

/// A harness that steps 1/60 s a frame, so two clicks a few frames apart are a double-click.
fn fast_harness() -> Harness {
    egui_kittest::Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_step_dt(1.0 / 60.0)
        .build_eframe(|cc| rusty_asn1::app::RustyApp::new_for_test(&cc.egui_ctx, temp_dir()))
}

fn steps(h: &mut Harness, n: usize) {
    for _ in 0..n {
        h.step();
    }
}

/// T11: double-clicking the detail title opens the rename field; Enter on the unchanged name saves
/// nothing, so `workspace.json` isn't written and the verdict made from the workspace stays.
#[test]
fn enter_on_the_unchanged_name_saves_nothing() {
    use rusty_asn1::pki::validate_view;
    let mut h = fast_harness();
    let (root_key, _, _, leaf) = with_ca_and_leaf(&mut h);
    let dir = h.state().ws.open.as_ref().unwrap().root.clone();
    let der = h
        .state()
        .ws
        .open
        .as_ref()
        .unwrap()
        .cert(&leaf)
        .unwrap()
        .cert
        .der
        .clone();
    {
        let app = h.state_mut();
        app.settings.validate.trust = rusty_asn1::state::TrustPref::Workspace;
        app.settings.validate.purpose = "tls-server".into();
        app.pki.validate.hostname = "api.example.test".into();
        validate_view::set_target_from_bytes(app, "api.example.test".into(), &der).unwrap();
        validate_view::run(app);
    }
    keys_screen(&mut h);
    h.state_mut().ws.keys.selected = Some(root_key);
    // Let the clicks made so far age out, so they can't count towards a double-click.
    steps(&mut h, 40);
    assert!(
        validate_view::has_result(h.state()),
        "{:?}",
        h.state().toasts
    );
    let generation = h.state().ws.open.as_ref().unwrap().generation;
    let json = std::fs::read(dir.join("workspace.json")).ok();

    // The detail panel's title: the rightmost label with the key's name (the other is its row).
    for _ in 0..2 {
        h.query_all_by_label("root")
            .max_by(|a, b| a.rect().min.x.total_cmp(&b.rect().min.x))
            .expect("the key's name")
            .click();
        steps(&mut h, 2);
    }
    assert!(
        h.query_by_label("Key name").is_some(),
        "the double-click opens the rename field"
    );
    h.key_press(egui::Key::Enter);
    steps(&mut h, 3);
    assert!(h.query_by_label("Key name").is_none(), "the field closed");

    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.display_name(&root_key), "root");
    assert_eq!(ws.generation, generation, "nothing was saved");
    assert_eq!(std::fs::read(dir.join("workspace.json")).ok(), json);
    assert!(validate_view::has_result(h.state()), "the verdict stays");
}

#[test]
fn new_key_panel_snapshot() {
    let mut h = harness();
    with_workspace(&mut h);
    light(&mut h);
    add_fixture_key(&mut h, "api.example.com", "m3/p256.key");
    click_sidebar(&mut h, "Keys");
    clear_toasts(&mut h);
    click_last(&mut h, "New key");
    h.hover_at(egui::pos2(500.0, 700.0));
    h.run();
    h.snapshot("new_key_panel");
}
