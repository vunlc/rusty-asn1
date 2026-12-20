//! M3 Task 10: workspaces in the app: the switcher, the sidebar screens, import, export and delete.

mod common;

use common::*;
use egui_kittest::kittest::Queryable;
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
    let config = temp_dir();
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
    assert_eq!(
        status,
        "~/ws · 0 keys · 1 certificate · 0 requests · 0 CRLs"
    );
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
fn encrypted_key_export_reads_back_with_its_password() {
    let mut h = harness();
    with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("api.key.pem");
    // The one full-strength (600,000-round) export in this file.
    transfer::export_to(
        h.state_mut(),
        key,
        ExportFormat::KeyEncrypted,
        Some("rusty-test"),
        &path,
    )
    .unwrap();
    let blocks = pki_core::pem::parse_blocks(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(blocks[0].label, "ENCRYPTED PRIVATE KEY");
    let read = PrivateKey::from_pem_block_with_password(&blocks[0], "rusty-test")
        .unwrap()
        .key;
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(
        read.spki().unwrap().der,
        ws.key(&key).unwrap().spki.as_ref().unwrap().der
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Without a password nothing is written.
    let missing = out.path().join("none.key.pem");
    let refused = transfer::export_to(
        h.state_mut(),
        key,
        ExportFormat::KeyEncrypted,
        None,
        &missing,
    );
    assert_eq!(refused, Err("Enter a password.".into()));
    assert!(!missing.exists());
}

#[test]
fn pkcs12_export_reads_back_with_its_password() {
    let mut h = harness();
    let (_, root, leaf_key, leaf) = with_ca_and_leaf(&mut h);
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("api.p12");
    // The legacy format uses 2048 rounds, so the test stays quick.
    transfer::export_to(
        h.state_mut(),
        leaf,
        ExportFormat::Pkcs12 { legacy: true },
        Some("rusty-test"),
        &path,
    )
    .unwrap();
    let pfx = pki_core::pkcs12::read_pfx(&std::fs::read(&path).unwrap(), "rusty-test").unwrap();
    let ws = h.state().ws.open.as_ref().unwrap();
    assert_eq!(pfx.keys.len(), 1);
    assert_eq!(
        pfx.keys[0].0.key.spki().unwrap().der,
        ws.key(&leaf_key).unwrap().spki.as_ref().unwrap().der
    );
    let chain: Vec<_> = pfx.certs.iter().map(|(c, _)| c.der.clone()).collect();
    assert_eq!(
        chain,
        vec![
            ws.cert(&leaf).unwrap().cert.der.clone(),
            ws.cert(&root).unwrap().cert.der.clone()
        ]
    );
    assert_eq!(
        h.state().toasts.last().unwrap().text,
        "Exported api.example.test to api.p12, with its private key."
    );
    // With its key here and unlocked, the panel has nothing to warn about.
    transfer::open_export(
        h.state_mut(),
        leaf,
        Some(ExportFormat::Pkcs12 { legacy: false }),
    );
    h.run();
    assert!(!has(&h, "This file will hold certificates only."));
    assert!(!has(
        &h,
        "The key is locked. Unlock it on the Keys screen to include it."
    ));
}

/// New 2: a PKCS#12 export without the key (not in the workspace, or locked) says so in the panel and the
/// toast.
#[test]
fn pkcs12_export_says_when_the_key_is_left_out() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    std::fs::copy(fixture_path("root.pem"), dir.join("certs/root.pem")).unwrap();
    workspace::rescan(h.state_mut());
    let root = h.state().ws.open.as_ref().unwrap().certs[0].id;
    transfer::open_export(
        h.state_mut(),
        root,
        Some(ExportFormat::Pkcs12 { legacy: true }),
    );
    h.run();
    assert!(has(&h, "This file will hold certificates only."));
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("root.p12");
    transfer::export_to(
        h.state_mut(),
        root,
        ExportFormat::Pkcs12 { legacy: true },
        Some("rusty-test"),
        &path,
    )
    .unwrap();
    assert!(
        h.state()
            .toasts
            .last()
            .unwrap()
            .text
            .ends_with("to root.p12, certificates only."),
        "{}",
        h.state().toasts.last().unwrap().text
    );

    // A locked key may be the certificate's: unlocking it is the way to include it.
    std::fs::copy(
        fixture_path("m3/p256-enc-aes256.key"),
        dir.join("keys/enc.key"),
    )
    .unwrap();
    workspace::rescan(h.state_mut());
    transfer::open_export(
        h.state_mut(),
        root,
        Some(ExportFormat::Pkcs12 { legacy: false }),
    );
    h.run();
    assert!(has(
        &h,
        "The key is locked. Unlock it on the Keys screen to include it."
    ));
    assert!(!has(&h, "This file will hold certificates only."));
}

#[test]
fn export_into_the_workspace_folder_is_refused() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    let key_file = dir.join("keys/api.pem");
    let before = std::fs::read(&key_file).unwrap();
    // The public key over the private key's own file, and through `..`.
    for target in [
        key_file.clone(),
        dir.join("certs/../keys/api.pem"),
        dir.join("certs/new.pub.pem"),
    ] {
        let refused = transfer::export_to(
            h.state_mut(),
            key,
            ExportFormat::PublicKeyPem,
            None,
            &target,
        );
        let e = refused.unwrap_err();
        assert!(
            e.ends_with(
                "is in the workspace folder, where exporting could replace a file the workspace \
                 keeps. Choose a folder outside the workspace."
            ),
            "{e}"
        );
    }
    assert_eq!(std::fs::read(&key_file).unwrap(), before);
    assert!(!dir.join("certs/new.pub.pem").exists());
    #[cfg(unix)]
    {
        // A link outside that points into the workspace is refused too.
        let out = tempfile::tempdir().unwrap();
        let link = out.path().join("link.pem");
        std::os::unix::fs::symlink(&key_file, &link).unwrap();
        assert!(
            transfer::export_to(h.state_mut(), key, ExportFormat::PublicKeyPem, None, &link)
                .is_err()
        );
        assert_eq!(std::fs::read(&key_file).unwrap(), before);
    }
}

#[test]
fn export_panel_closes_when_its_screen_is_left() {
    let mut h = harness();
    with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    click_sidebar(&mut h, "Keys");
    transfer::open_export(h.state_mut(), key, Some(ExportFormat::PublicKeyPem));
    h.run();
    assert!(has(&h, "Export api"));
    assert_eq!(
        h.state().ws.transfer.export.as_ref().unwrap().format,
        ExportFormat::PublicKeyPem
    );
    click_sidebar(&mut h, "Workbench");
    assert!(h.state().ws.transfer.export.is_none());
    assert!(!has(&h, "Export api"));
}

#[test]
fn reopening_the_open_workspace_keeps_the_screens() {
    let mut h = harness();
    let dir = with_workspace(&mut h);
    let key = add_key(&mut h, "api", KeyAlgorithm::P256);
    h.state_mut().ws.keys.selected = Some(key);
    assert!(workspace::open_at(h.state_mut(), &dir));
    assert_eq!(h.state().ws.keys.selected, Some(key));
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

#[test]
fn a_toast_doesnt_swallow_clicks_on_centred_buttons() {
    let mut h = harness();
    light(&mut h);
    transfer::import_path(h.state_mut(), &fixture_path("root.pem"));
    h.run();
    assert!(has(&h, "Open a workspace first, then import."));
    // A real pointer click in the middle of the button, as a user makes it.
    let center = h.get_by_label("Paste text").rect().center();
    h.hover_at(center);
    h.run();
    h.input_mut().events.push(egui::Event::PointerButton {
        pos: center,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    h.run();
    h.input_mut().events.push(egui::Event::PointerButton {
        pos: center,
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    h.run();
    assert!(
        has(&h, "Open a workspace first, then import."),
        "the toast still shows"
    );
    assert_eq!(h.state().tabs.len(), 1, "the click reached the button");
}
