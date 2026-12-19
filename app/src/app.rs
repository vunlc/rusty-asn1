//! Application state and the `eframe::App` implementation.

use crate::theme::ThemePref;
use crate::workbench::DocTab;
use crate::{Args, fonts, shell, theme};
use asn1_core::oid::OidRegistry;
use asn1_core::schema::SchemaSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Workbench,
    Tool(ToolKind),
    Settings,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Dump,
    Converter,
    Hashes,
    OidDictionary,
    Modules,
    Compare,
}

impl ToolKind {
    pub fn title(self) -> &'static str {
        match self {
            ToolKind::Dump => "Text dump",
            ToolKind::Converter => "Converter",
            ToolKind::Hashes => "Hashes",
            ToolKind::OidDictionary => "OID dictionary",
            ToolKind::Modules => "Schema modules",
            ToolKind::Compare => "Compare",
        }
    }
}

pub struct RustyApp {
    pub screen: Screen,
    pub tabs: Vec<DocTab>,
    pub active: Option<usize>,
    pub oids: OidRegistry,
    pub schemas: SchemaSet,
    pub theme: ThemePref,
    /// Files from the command line or the open dialog, opened by the tree view task.
    pub pending_files: Vec<PathBuf>,
    pub config_dir: PathBuf,
    pub(crate) untitled_counter: usize,
}

impl RustyApp {
    pub fn new(cc: &eframe::CreationContext, args: Args) -> Self {
        let config_dir = directories::ProjectDirs::from("dev", "rusty-asn1", "Rusty ASN.1")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_default();
        let mut app = Self::new_for_test(&cc.egui_ctx, config_dir);
        app.pending_files = args.files;
        app
    }

    pub fn new_for_test(ctx: &egui::Context, config_dir: PathBuf) -> Self {
        egui_extras::install_image_loaders(ctx);
        fonts::install(ctx);
        let pref = ThemePref::System;
        theme::apply(ctx, pref);
        Self {
            screen: Screen::Workbench,
            tabs: Vec::new(),
            active: None,
            oids: OidRegistry::builtin(),
            schemas: SchemaSet::bundled(),
            theme: pref,
            pending_files: Vec::new(),
            config_dir,
            untitled_counter: 0,
        }
    }

    /// Open a new empty input-text document and make it active.
    pub fn new_input_tab(&mut self) {
        self.untitled_counter += 1;
        self.tabs.push(DocTab::new_input(format!("Untitled {}", self.untitled_counter)));
        self.active = Some(self.tabs.len() - 1);
        self.screen = Screen::Workbench;
    }

    /// Close a tab and keep `active` pointing at a sensible neighbour.
    pub fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs.remove(index);
        self.active = match self.active {
            _ if self.tabs.is_empty() => None,
            Some(a) if a > index => Some(a - 1),
            Some(a) if a == index => Some(index.min(self.tabs.len() - 1)),
            other => other,
        };
    }

    pub fn set_theme(&mut self, ctx: &egui::Context, pref: ThemePref) {
        self.theme = pref;
        theme::apply(ctx, pref);
    }
}

impl eframe::App for RustyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        shell::show(self, ui);
    }
}
