//! Ways to get a file into the workbench: the file dialog, drag and drop, samples and recent files.

use crate::app::RustyApp;
use egui::containers::menu::{MenuButton, MenuConfig};
use egui::{Button, Ui};
use std::path::{Path, PathBuf};

macro_rules! samples {
    ($($name:literal),* $(,)?) => {
        /// The bundled sample files, by file name.
        pub const SAMPLES: &[(&str, &[u8])] = &[
            $(($name, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/samples/", $name)) as &[u8])),*
        ];
    };
}

samples! {
    "PKCS12.pfx",
    "PKCS1_DSA_PRIVATE.pem",
    "PKCS1_DSA_PUB.pub",
    "PKCS1_EC_PRIVATE.pem",
    "PKCS1_RSA_PRIVATE.pem",
    "PKCS1_RSA_PUB.pub",
    "PKCS7_Certs.p7b",
    "PKCS7_CompressedData.txt",
    "PKCS7_EncryptedData.txt",
    "PKCS7_SignedData.txt",
    "PKCS8_DSA_PRIVATE.pem",
    "PKCS8_DSA_PUB.pub",
    "PKCS8_EC_PRIVATE.pem",
    "PKCS8_EC_PUB.pub",
    "PKCS8_RSA_PRIVATE.pem",
    "PKCS8_RSA_PUB.pub",
    "Test_MultiBytesTag.crt",
    "X509.cer",
    "X509_CRL.crl",
}

const ASN1_EXTENSIONS: &[&str] = &[
    "der", "cer", "crt", "pem", "p7b", "p7c", "p12", "pfx", "csr", "req", "crl", "key", "pub",
    "txt",
];

/// Ask for a file with the system dialog and open it.
pub fn open_dialog(app: &mut RustyApp) {
    let picked = rfd::FileDialog::new()
        .add_filter("ASN.1 and PKI files", ASN1_EXTENSIONS)
        .add_filter("All files", &["*"])
        .pick_file();
    if let Some(path) = picked {
        app.open_path(&path);
    }
}

/// Open files dropped on the window, from their path when there is one, else from their bytes.
pub fn handle_dropped(app: &mut RustyApp, ctx: &egui::Context) {
    let dropped = ctx.input(|i| i.raw.dropped_files.clone());
    handle_dropped_files(app, dropped);
}

/// Files dropped on the Validate screen become its target and open no tab; elsewhere they open as tabs.
pub fn handle_dropped_files(app: &mut RustyApp, files: Vec<egui::DroppedFileHandle>) {
    for file in files {
        let path = file.path();
        let name = path.file_name().map_or_else(
            || "Dropped file".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        if app.screen == crate::app::Screen::Validate {
            let bytes = if path.is_file() {
                crate::app::read_capped(path).map_err(|e| e.to_string())
            } else {
                file.bytes()
            };
            match bytes {
                Ok(bytes) => {
                    if let Err(e) =
                        crate::pki::validate_view::set_target_from_bytes(app, name, &bytes)
                    {
                        app.toast(e);
                    }
                }
                Err(e) => app.toast(format!(
                    "Couldn't open {}: {e}.",
                    pki_core::escape_text(&name)
                )),
            }
            continue;
        }
        if path.is_file() {
            app.open_path(path);
            continue;
        }
        match file.bytes() {
            Ok(bytes) => app.open_bytes(name, bytes, None),
            Err(e) => app.toast(format!("Couldn't open {name}: {e}.")),
        }
    }
}

/// A button that opens a menu listing the samples; opens the one chosen.
pub fn samples_menu(app: &mut RustyApp, ui: &mut Ui, button: Button<'_>) {
    let mut chosen = None;
    let (response, _) = MenuButton::from_button(button)
        .config(MenuConfig::new())
        .ui(ui, |ui| {
            for (i, (name, _)) in SAMPLES.iter().enumerate() {
                if ui.button(*name).clicked() {
                    chosen = Some(i);
                }
            }
        });
    response.on_hover_text("Samples");
    if let Some(i) = chosen {
        let (name, bytes) = SAMPLES[i];
        app.open_bytes(name.to_owned(), bytes.to_vec(), None);
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Open a recent file; if it has gone, say so and forget it.
fn open_recent(app: &mut RustyApp, path: PathBuf) {
    if path.is_file() {
        app.open_path(&path);
    } else {
        app.toast(format!(
            "\"{}\" is no longer at {}.",
            file_name(&path),
            path.display()
        ));
        app.settings.recent.retain(|p| *p != path);
        app.save_settings();
    }
}

/// The recent-files list shown under the empty-state buttons.
pub fn recent_list(app: &mut RustyApp, ui: &mut Ui) {
    if app.settings.recent.is_empty() {
        return;
    }
    ui.add_space(20.0);
    ui.label(egui::RichText::new("Recent").strong());
    let mut chosen = None;
    for path in &app.settings.recent {
        let button = Button::new(file_name(path)).frame(false);
        if ui
            .add(button)
            .on_hover_text(path.display().to_string())
            .clicked()
        {
            chosen = Some(path.clone());
        }
    }
    if let Some(path) = chosen {
        open_recent(app, path);
    }
}
