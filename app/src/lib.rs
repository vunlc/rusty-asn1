//! Rusty ASN.1 desktop app.

pub mod about;
pub mod app;
pub mod commands;
pub mod fonts;
pub mod icons;
pub mod pki;
pub mod settings_view;
pub mod shell;
pub mod state;
pub mod theme;
pub mod tools;
pub mod workbench;
pub mod workspace;

use std::path::PathBuf;

/// Command-line arguments: files to open at startup.
#[derive(Debug, Default, Clone)]
pub struct Args {
    pub files: Vec<PathBuf>,
}

impl Args {
    pub fn parse() -> Self {
        Self {
            files: std::env::args_os().skip(1).map(PathBuf::from).collect(),
        }
    }
}

pub fn run(args: Args) -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!(
        "../../assets/brand/generated/app-icon-256.png"
    ))
    .expect("bundled app icon is a valid PNG");
    let viewport = egui::ViewportBuilder::default()
        .with_title("Rusty ASN.1")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([960.0, 600.0])
        .with_icon(icon);
    let options = eframe::NativeOptions {
        viewport,
        event_loop_builder: Some(Box::new(|_builder| {
            // winit's default macOS menu binds ⌘Q to terminate:, which ends the app without a close request,
            // so unsaved private keys would be lost without the quit prompt. Without it, ⌘Q reaches the app
            // as a key press and runs the Quit command.
            #[cfg(target_os = "macos")]
            {
                use winit::platform::macos::EventLoopBuilderExtMacOS as _;
                _builder.with_default_menu(false);
            }
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Rusty ASN.1",
        options,
        Box::new(|cc| Ok(Box::new(app::RustyApp::new(cc, args)))),
    )
}
