//! M3 Task 10: workspaces in the app: the switcher, the sidebar screens, import, export and delete.

mod common;

use common::*;
use pki_core::privkey::{KeyAlgorithm, PrivateKey};
use pki_core::workspace::ExportFormat;
use rusty_asn1::app::Screen;
use rusty_asn1::state::Settings;
use rusty_asn1::workspace::{self, transfer};

#[test]
fn sidebar_lists_workspace_screens() {
    let mut h = harness();
    h.run();
    for label in [
        "Workbench",
        "Keys",
        "Certificates",
        "Requests",
        "CRLs",
        "Templates",
        "Validate",
        "Tools",
        "Settings",
    ] {
        assert!(has(&h, label), "{label}");
    }
    for (label, screen) in [
        ("Keys", Screen::Keys),
        ("Requests", Screen::Requests),
        ("CRLs", Screen::Crls),
        ("Templates", Screen::Templates),
    ] {
        click_sidebar(&mut h, label);
        assert_eq!(h.state().screen, screen, "{label}");
    }
}

#[test]
fn no_workspace_shows_choice() {
    let mut h = harness();
    h.run();
    click_sidebar(&mut h, "Keys");
    assert!(has(&h, "No workspace open"));
    assert!(has(&h, "New workspace…"));
    assert!(has(&h, "Open workspace…"));
}

#[test]
fn create_workspace_makes_folders() {
    let mut h = harness();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("ws");
    assert!(workspace::create_at(h.state_mut(), &dir));
    for sub in ["keys", "certs", "requests", "crls", "templates"] {
        assert!(dir.join(sub).is_dir(), "{sub}");
    }
    assert!(dir.join("workspace.json").is_file());
    let prefs = &h.state().settings.workspaces;
    assert_eq!(prefs.recent[0], dir);
    assert_eq!(prefs.last.as_deref(), Some(dir.as_path()));
    let status = workspace::status_text(h.state()).unwrap();
    assert!(
        status.ends_with("ws · 0 keys · 0 certificates · 0 requests · 0 CRLs"),
        "{status}"
    );

    let full = tmp.path().join("full");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("notes.txt"), "hello").unwrap();
    assert!(!workspace::create_at(h.state_mut(), &full));
    let toast = &h.state().toasts.last().unwrap().text;
    assert!(
        toast.ends_with("full isn't empty. Choose a new folder, or use Open workspace…"),
        "{toast}"
    );
    assert!(!full.join("workspace.json").exists());
    // The open workspace is still the first one.
    assert_eq!(h.state().ws.open.as_ref().unwrap().root, dir);
}

const NOTICE: &str = "Private keys are stored unencrypted, with file permissions 0600.";

#[test]
fn key_notice_shows_once() {
    let config = tempfile::tempdir().unwrap().keep();
    let mut h = harness_in(config.clone());
    let dir = with_workspace(&mut h);
    click_sidebar(&mut h, "Keys");
    assert!(has(&h, NOTICE));
    click_last(&mut h, "Got it");
    assert!(!has(&h, NOTICE));
    assert!(h.state().settings.workspaces.key_notice_seen);

    let mut again = harness_in(config);
    assert!(workspace::open_at(again.state_mut(), &dir));
    again.run();
    click_sidebar(&mut again, "Keys");
    assert!(!has(&again, NOTICE));
}

fn set_focus(h: &mut Harness, focused: bool) {
    h.input_mut()
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .focused = Some(focused);
    h.run();
}

#[test]
fn rescan_on_focus_picks_up_new_files() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    click_sidebar(&mut h, "Keys");
    set_focus(&mut h, true);
    set_focus(&mut h, false);
    std::fs::write(dir.join("certs/root.pem"), fixture("root.pem")).unwrap();
    // Nothing is read while the window is in the background.
    let status = workspace::status_text(h.state()).unwrap();
    assert!(status.contains("0 certificates"), "{status}");
    set_focus(&mut h, true);
    let status = workspace::status_text(h.state()).unwrap();
    assert!(status.contains("· 1 certificate ·"), "{status}");
    assert!(has(&h, &status), "the status bar shows it");
}

#[test]
fn import_pfx_asks_for_password() {
    let mut h = harness();
    with_workspace(&mut h);
    transfer::import_path(h.state_mut(), &fixture_path("m3/int.p12"));
    h.run();
    assert!(has(&h, "Password for int.p12"));
    assert!(has(&h, "This PKCS#12 file is protected by a password."));
    assert!(h.state().modal_open());

    transfer::submit_password(h.state_mut(), "nope");
    h.run();
    assert!(has(&h, "The password is wrong, or the file is damaged."));
    assert!(has(&h, "Password for int.p12"));

    transfer::submit_password(h.state_mut(), "rusty-test");
    h.run();
    assert!(!has(&h, "Password for int.p12"));
    let toasts: Vec<_> = h.state().toasts.iter().map(|t| t.text.clone()).collect();
    assert!(
        toasts.iter().any(|t| t == "Imported 3 items from int.p12."),
        "{toasts:?}"
    );
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(ws.keys.len(), 1);
    assert_eq!(ws.certs.len(), 2);
}

#[test]
fn import_without_a_workspace_says_so() {
    let mut h = harness();
    transfer::import_path(h.state_mut(), &fixture_path("root.pem"));
    assert_eq!(
        h.state().toasts.last().unwrap().text,
        "Open a workspace first, then import."
    );
}

#[test]
fn delete_needs_confirmation() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    let key = add_key(&mut h, "doomed", KeyAlgorithm::P256);
    let file = dir.join("keys/doomed.pem");
    assert!(file.is_file());
    let body = "The key file keys/doomed.pem will be deleted. This can't be undone, and anything \
                signed with this key can no longer be renewed or re-signed here.";

    transfer::confirm_delete(h.state_mut(), key);
    h.run();
    assert!(has(&h, "Delete doomed?"));
    assert!(has(&h, body));
    assert!(file.is_file());
    click_last(&mut h, "Cancel");
    assert!(!has(&h, "Delete doomed?"));
    assert!(file.is_file());

    transfer::confirm_delete(h.state_mut(), key);
    h.run();
    click_last(&mut h, "Delete");
    assert!(!file.exists());
    assert!(h.state().ws.open.as_ref().unwrap().key(&key).is_none());
}

#[cfg(unix)]
#[test]
fn key_export_is_owner_only_even_over_existing_file() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = harness();
    with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("out.pem");
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    transfer::export_to(h.state_mut(), key, ExportFormat::KeyPem, None, &path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let blocks = pki_core::pem::parse_blocks(&std::fs::read(&path).unwrap()).unwrap();
    let exported = PrivateKey::from_pem_block(&blocks[0]).unwrap().key;
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(
        exported.spki().unwrap().der,
        ws.key(&key).unwrap().spki.as_ref().unwrap().der
    );
    assert_eq!(
        h.state().toasts.last().unwrap().text,
        "Exported api to out.pem."
    );
}

#[test]
fn export_panel_lists_the_formats_that_apply() {
    let mut h = harness();
    let (root_key, root, _, _) = with_ca_and_leaf(&mut h);
    transfer::open_export(h.state_mut(), root, None);
    h.run();
    assert!(has(&h, "Export Test Root"));
    for label in [
        "PEM",
        "DER",
        "PEM with chain",
        "PKCS#7 (.p7b)",
        "PKCS#12 (.p12)",
    ] {
        assert!(has(&h, label), "{label}");
    }
    assert!(!has(&h, "Private key (PKCS#8 PEM)"));
    transfer::open_export(h.state_mut(), root_key, Some(ExportFormat::PublicKeyPem));
    h.run();
    assert!(has(&h, "Export root"));
    assert!(has(&h, "Private key (PKCS#8 PEM)"));
    assert!(!has(&h, "PEM with chain"));
}

#[test]
fn palette_lists_workspace_commands() {
    assert!(
        rusty_asn1::commands::filter("new key")
            .iter()
            .any(|c| c.label == "New key")
    );
    let mut h = harness();
    assert!(!rusty_asn1::commands::enabled(h.state(), "new-key"));
    assert!(rusty_asn1::commands::enabled(h.state(), "keys"));
    with_workspace(&mut h);
    assert!(rusty_asn1::commands::enabled(h.state(), "new-key"));
    rusty_asn1::commands::run(h.state_mut(), "new-key");
    assert_eq!(h.state().screen, Screen::Keys);
}

#[test]
fn last_workspace_is_remembered() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    let config = h.state().config_dir.clone();
    assert_eq!(Settings::load(&config).workspaces.last, Some(dir));
}

#[test]
fn pkcs12_view_imports_into_workspace() {
    let mut h = harness();
    with_workspace(&mut h);
    h.state_mut()
        .open_bytes("int.p12".into(), fixture("m3/int.p12"), None);
    h.run();
    click_last(&mut h, "Certificates");
    click_last(&mut h, "Import into workspace…");
    assert!(has(&h, "Password for int.p12"));
}
