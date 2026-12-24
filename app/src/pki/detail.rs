//! Detail views for certificates, requests and CRLs, shared by the workbench "Certificate" view and the
//! Certificates screen. Every piece of text that comes from a certificate is already escaped by pki-core.

use crate::app::{RustyApp, Screen};
use crate::theme::Palette;
use crate::workbench::TabView;
use crate::{fonts, icons};
use asn1_core::hash::{HashAlg, digest_hex};
use asn1_core::oid::OidRegistry;
use chrono::{DateTime, Utc};
use egui::{Align, Button, Color32, FontId, Image, Label, Layout, RichText, Sense, Ui, vec2};
use pki_core::alg::signature_algorithm_name;
use pki_core::cert::{Certificate, Extension, colon_hex};
use pki_core::crl::Crl;
use pki_core::csr::Csr;
use pki_core::escape_text;
use pki_core::ext::{self, ExtDisplay};
use pki_core::oids;
use pki_core::sig::SigOutcome;
use pki_core::source::{Item, PkiObject};
use pki_core::validate::{path, revocation};
use pki_core::workspace::ItemId;

/// Wide enough for the longest label of a detail card ("Basic constraints", "Key purposes").
const LABEL_WIDTH: f32 = 120.0;
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S UTC";

/// What a click in a detail view asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailAction {
    OpenInWorkbench {
        offset: usize,
    },
    Validate {
        item: usize,
    },
    /// Import the tab's PKCS#12 file into the open workspace.
    ImportIntoWorkspace,
    /// Choose a workspace key to sign the tab's certificate, CRL or request again with.
    Resign,
    /// Something done to a workspace certificate from its detail (Task 13).
    Workspace {
        id: ItemId,
        action: WorkspaceAction,
    },
    /// One of the buttons of a workspace request or CRL (`DetailCtx::file_buttons`).
    File(FileAction),
}

/// The buttons of a workspace request or CRL, shown with the detail's other actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAction {
    Sign,
    Export,
    Delete,
}

/// What the detail of a workspace certificate asks for besides M2's actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceAction {
    /// Save this name (as typed).
    Rename(String),
    /// Save this comment (as typed).
    Comment(String),
    /// Trust the CA for validation, or stop.
    Trust(bool),
    Export,
    Renew,
    Revoke,
    Unrevoke,
    Delete,
}

/// What the detail shows of a workspace certificate besides the certificate, read out of the workspace by
/// the Certificates screen. Names are raw (escaped when shown); `revoked` is ready to show.
#[derive(Debug, Clone)]
pub struct WorkspaceCert {
    pub id: ItemId,
    pub name: String,
    pub comment: String,
    /// The name of the workspace key of the certificate.
    pub key: Option<String>,
    /// The name of the workspace CA that issued it.
    pub issuer: Option<String>,
    pub is_ca: bool,
    pub trusted: bool,
    /// "Revoked on 2026-06-01 (Key compromise)".
    pub revoked: Option<String>,
    pub can_renew: bool,
    /// Its issuer is in the workspace, so it can be revoked or unrevoked.
    pub can_revoke: bool,
}

/// What a detail view needs besides the item: the time, the OID names and the workspace context. Later
/// tasks add fields here (the signature of `show_item` stays as it is); build one with `DetailCtx::new` and
/// set the fields that apply.
pub struct DetailCtx<'a> {
    pub now: DateTime<Utc>,
    pub oids: &'a OidRegistry,
    /// The open workspace.
    pub workspace: Option<&'a pki_core::workspace::Workspace>,
    /// The workspace item shown, for its workspace extras (Task 13).
    pub workspace_item: Option<pki_core::workspace::ItemId>,
    /// The item is the only certificate, CRL or request of a workbench tab, and a workspace key is ready
    /// to sign it again: the detail offers "Re-sign with workspace key…".
    pub can_resign: bool,
    /// The workspace extras of the certificate shown (Task 13).
    pub workspace_cert: Option<&'a WorkspaceCert>,
    /// The detail is of a workspace request or CRL: it offers Export… and Delete…, and Sign… when
    /// this is true.
    pub file_buttons: Option<bool>,
}

impl<'a> DetailCtx<'a> {
    /// No workspace context.
    pub fn new(now: DateTime<Utc>, oids: &'a OidRegistry) -> Self {
        DetailCtx {
            now,
            oids,
            workspace: None,
            workspace_item: None,
            can_resign: false,
            workspace_cert: None,
            file_buttons: None,
        }
    }
}

/// The status icon and sentence under a certificate's name. They describe the validity dates only,
/// which are not a verdict: inside the period the icon is the neutral one. The green check is kept
/// for a Valid validation result.
pub fn status_line(cert: &Certificate, now: DateTime<Utc>) -> (&'static str, String) {
    if now < cert.not_before {
        return (
            "not-yet-valid",
            format!("Not valid until {}", cert.not_before.format("%Y-%m-%d")),
        );
    }
    if now > cert.not_after {
        let days = (now - cert.not_after).num_days();
        let text = match days {
            0 => "Expired today".to_string(),
            1 => "Expired 1 day ago".to_string(),
            n => format!("Expired {n} days ago"),
        };
        return ("expired", text);
    }
    let text = match (cert.not_after - now).num_days() {
        0 => "Expires today".to_string(),
        1 => "Expires in 1 day".to_string(),
        n => format!("Expires in {n} days"),
    };
    ("info", text)
}

/// The status icon and sentence under a CRL's name; like a certificate's dates, not a verdict.
pub fn crl_status_line(crl: &Crl, now: DateTime<Utc>) -> (&'static str, String) {
    match crl.next_update {
        Some(next) if next >= now => (
            "info",
            match (next - now).num_days() {
                1 => "Next update in 1 day".to_string(),
                n => format!("Next update in {n} days"),
            },
        ),
        Some(next) => (
            "expired",
            format!("Out of date since {}", next.format("%Y-%m-%d")),
        ),
        None => ("info", "No next update".to_string()),
    }
}

/// How far through its validity period the certificate is at `now`, from 0 to 1.
pub fn validity_fraction(cert: &Certificate, now: DateTime<Utc>) -> f32 {
    let total = (cert.not_after - cert.not_before).num_seconds();
    if total <= 0 {
        return 1.0;
    }
    let done = (now - cert.not_before).num_seconds();
    (done as f64 / total as f64).clamp(0.0, 1.0) as f32
}

/// The colour of a status icon's sentence.
pub fn status_color(icon: &str) -> Color32 {
    let p = Palette::PATINA;
    match icon {
        "valid" | "trusted" => p.verdigris,
        "expired" | "not-yet-valid" | "warning" | "untrusted" => p.brass,
        "invalid" | "revoked" => p.crimson,
        _ => p.slate,
    }
}

/// Heading text: semibold, in the strong text colour unless a colour is set on it.
pub(crate) fn semibold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text.into())
        .font(FontId::new(size, fonts::semibold()))
        .strong()
}

pub(crate) fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).font(FontId::monospace(13.0))
}

pub(crate) fn icon<'a>(source: egui::ImageSource<'a>, size: f32) -> Image<'a> {
    Image::new(source).fit_to_exact_size(vec2(size, size))
}

pub(crate) fn weak(ui: &Ui, text: &str) -> RichText {
    RichText::new(text).color(ui.visuals().weak_text_color())
}

/// A primary (rust) button with a white icon.
pub fn primary_button<'a>(icon_name: &str, label: &'a str) -> Button<'a> {
    let white = Color32::WHITE;
    Button::new((
        icon(icons::ui_colored(icon_name, white), 16.0),
        RichText::new(label).color(white),
    ))
    .fill(Palette::PATINA.rust)
}

/// A destructive confirm button: white on crimson. The Delete, Revoke and Remove buttons of the
/// confirmation dialogs all use it.
pub fn danger_button<'a>(label: &'a str) -> Button<'a> {
    Button::new(RichText::new(label).color(Color32::WHITE)).fill(Palette::PATINA.crimson)
}

/// The title of a dialog: semibold 16 pt in the strong text colour, the same in every dialog.
pub fn dialog_title(ui: &mut Ui, text: impl Into<String>) {
    let color = ui.visuals().strong_text_color();
    ui.add(Label::new(semibold(text, 16.0).color(color)).wrap());
}

/// A row of buttons laid out from the right edge, wrapping to a new line when the pane is too narrow
/// (the first button added is the rightmost).
pub(crate) fn button_row(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    // One row high to begin with (a scroll area offers unbounded height, which a centred layout would
    // fill); the row grows when the buttons wrap.
    let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
    ui.allocate_ui_with_layout(
        size,
        Layout::right_to_left(Align::Center).with_main_wrap(true),
        add,
    );
}

/// A plain button with a UI icon.
pub fn icon_button<'a>(ui: &Ui, icon_name: &str, label: &'a str) -> Button<'a> {
    Button::new((icon(icons::ui(ui.ctx(), icon_name), 16.0), label))
}

fn header(
    ui: &mut Ui,
    entity: &str,
    title: &str,
    status: Option<(&str, String)>,
    extra: Option<String>,
) {
    ui.horizontal(|ui| {
        ui.add(icon(icons::entity(ui.ctx(), entity), 48.0));
        ui.vertical(|ui| {
            let color = ui.visuals().strong_text_color();
            ui.add(Label::new(semibold(title, 22.0).color(color)).truncate());
            ui.horizontal(|ui| {
                if let Some((name, text)) = status {
                    ui.add(icon(icons::status(name), 16.0));
                    ui.label(RichText::new(text).color(status_color(name)));
                }
                if let Some(extra) = extra {
                    ui.add_space(12.0);
                    // Cut, not clipped and not widening the pane, when the pane is narrow.
                    ui.add(Label::new(weak(ui, &extra)).truncate());
                }
            });
        });
    });
}

/// A label column of fixed width, then whatever `content` adds.
pub(crate) fn row(ui: &mut Ui, label: &str, content: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(LABEL_WIDTH, 20.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_size(vec2(LABEL_WIDTH, 20.0));
                ui.label(weak(ui, label));
            },
        );
        content(ui);
    });
}

fn text_row(ui: &mut Ui, label: &str, text: &str) {
    row(ui, label, |ui| {
        ui.add(Label::new(text).wrap());
    });
}

fn mono_row(ui: &mut Ui, label: &str, text: &str) {
    row(ui, label, |ui| {
        ui.add(Label::new(mono(text)).wrap());
    });
}

/// A label, a truncated monospace value and a copy button.
pub(crate) fn copy_row(ui: &mut Ui, label: &str, value: &str, copy_label: &str) {
    let text_width =
        (ui.available_width() - LABEL_WIDTH - 2.0 * ui.spacing().item_spacing.x - 22.0).max(40.0);
    row(ui, label, |ui| {
        ui.allocate_ui_with_layout(
            vec2(text_width, 20.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_width(text_width);
                ui.add(Label::new(mono(value)).truncate());
            },
        );
        let image = icon(icons::ui(ui.ctx(), "copy"), 14.0).alt_text(copy_label.to_string());
        if ui
            .add(Button::image(image).frame(false))
            .on_hover_text(copy_label)
            .clicked()
        {
            ui.ctx().copy_text(value.to_string());
        }
    });
}

pub(crate) fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    egui::Frame::group(ui.style())
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
}

fn colon_from_hex(hex: &str) -> String {
    hex.to_uppercase()
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

fn validity_bar(ui: &mut Ui, cert: &Certificate, now: DateTime<Utc>) {
    let width = (ui.available_width() - LABEL_WIDTH - ui.spacing().item_spacing.x - 4.0).max(60.0);
    row(ui, "Validity", |ui| {
        ui.vertical(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(width, 14.0), Sense::hover());
            let bar = egui::Rect::from_center_size(rect.center(), vec2(rect.width(), 6.0));
            let p = Palette::PATINA;
            let painter = ui.painter();
            painter.rect_filled(
                bar,
                3.0,
                ui.visuals().weak_text_color().gamma_multiply(0.25),
            );
            let fraction = validity_fraction(cert, now);
            let mut fill = bar;
            fill.set_right(bar.left() + bar.width() * fraction);
            painter.rect_filled(fill, 3.0, p.brass);
            // The tick is where `now` falls, held at the bar's ends.
            let tick_x = bar.left() + bar.width() * fraction;
            painter.line_segment(
                [
                    egui::pos2(tick_x, rect.top()),
                    egui::pos2(tick_x, rect.bottom()),
                ],
                egui::Stroke::new(2.0, p.crimson),
            );
            ui.horizontal(|ui| {
                ui.set_width(width);
                ui.label(mono(cert.not_before.format("%Y-%m-%d").to_string()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(mono(cert.not_after.format("%Y-%m-%d").to_string()));
                });
            });
            let (line, _) = ui.allocate_exact_size(vec2(width, 16.0), Sense::hover());
            let label = "Today";
            let font = FontId::new(13.0, fonts::semibold());
            let galley = ui.painter().layout_no_wrap(label.into(), font, p.crimson);
            let x = (tick_x - galley.size().x / 2.0).clamp(
                line.left(),
                (line.right() - galley.size().x).max(line.left()),
            );
            ui.painter()
                .galley(egui::pos2(x, line.top()), galley, p.crimson);
            ui.add_space(0.0);
        });
    });
}

fn extension_name(display: &ExtDisplay, oids: &OidRegistry) -> String {
    match display.name {
        Some(name) => name.to_string(),
        None => oids
            .name(&display.oid)
            .map_or_else(|| display.oid.clone(), str::to_string),
    }
}

/// What the critical flag means, for the extensions of a CRL or of anything else.
fn critical_meaning(kind: &str) -> &'static str {
    match kind {
        "crl" => "Critical: software that doesn't support this extension must not use this CRL.",
        _ => "Critical: software that doesn't support this extension must reject the certificate.",
    }
}

/// Why the critical flag is a problem for Rusty ASN.1, if it is one.
fn critical_problem(extension: &Extension, kind: &str) -> Option<&'static str> {
    match kind {
        "crl" => revocation::critical_problem(extension),
        _ => path::critical_problem(extension),
    }
}

/// One collapsible row per extension.
fn extension_rows(ui: &mut Ui, extensions: &[Extension], key: (usize, &str), oids: &OidRegistry) {
    let p = Palette::PATINA;
    for (i, extension) in extensions.iter().enumerate() {
        let display = ext::describe(extension);
        let problem = critical_problem(extension, key.1);
        let id = ui.make_persistent_id(("pki-ext", key.0, key.1, i));
        let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
        let mut toggle = false;
        ui.horizontal(|ui| {
            let chevron = if open {
                "chevron-down"
            } else {
                "chevron-right"
            };
            let image = icon(icons::ui(ui.ctx(), chevron), 14.0).alt_text(if open {
                "Collapse"
            } else {
                "Expand"
            });
            toggle |= ui.add(Button::image(image).frame(false)).clicked();
            ui.allocate_ui_with_layout(
                vec2(200.0, 22.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    let name = Label::new(semibold(extension_name(&display, oids), 14.0))
                        .truncate()
                        .sense(Sense::click());
                    toggle |= ui.add(name).clicked();
                },
            );
            ui.allocate_ui_with_layout(
                vec2(72.0, 22.0),
                Layout::left_to_right(Align::Center),
                |ui| {
                    if display.critical {
                        // Critical alone is no problem; an extension Rusty ASN.1 can't honour is.
                        let color = match problem {
                            Some(_) => p.brass,
                            None => ui.visuals().text_color(),
                        };
                        egui::Frame::new()
                            .fill(color.gamma_multiply(0.12))
                            .corner_radius(9.0)
                            .inner_margin(vec2(8.0, 1.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new("critical").color(color).size(12.0))
                                    .on_hover_text(problem.unwrap_or(critical_meaning(key.1)));
                            });
                    }
                },
            );
            ui.add(Label::new(display.summary.clone()).truncate());
        });
        if toggle {
            open = !open;
            ui.data_mut(|d| d.insert_temp(id, open));
        }
        if open {
            ui.indent(id, |ui| {
                if let Some(error) = &display.error {
                    ui.label(RichText::new(error).color(p.crimson));
                }
                // Without the column count, the values wrap at the grid's minimum cell width.
                egui::Grid::new(id.with("grid"))
                    .num_columns(2)
                    .show(ui, |ui| {
                        for (name, value) in &display.details {
                            ui.label(weak(ui, name));
                            ui.add(Label::new(value.clone()).wrap());
                            ui.end_row();
                        }
                    });
                if let Some(problem) = problem {
                    ui.add(Label::new(RichText::new(problem).color(p.brass)).wrap());
                }
                if display.critical {
                    ui.add(Label::new(weak(ui, critical_meaning(key.1))).wrap());
                }
                ui.label(weak(ui, &format!("OID {}", display.oid)));
            });
        }
        ui.separator();
    }
}

fn extensions_section(
    ui: &mut Ui,
    title: &str,
    extensions: &[Extension],
    key: (usize, &str),
    oids: &OidRegistry,
) {
    if extensions.is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.label(semibold(title, 16.0));
    ui.add_space(4.0);
    extension_rows(ui, extensions, key, oids);
}

fn action_buttons(
    ui: &mut Ui,
    offset: usize,
    validate: Option<usize>,
    resign: bool,
) -> Vec<DetailAction> {
    let mut actions = Vec::new();
    button_row(ui, |ui| {
        if resign
            && ui
                .add(icon_button(ui, "sign", "Re-sign with workspace key…"))
                .clicked()
        {
            actions.push(DetailAction::Resign);
        }
        if ui
            .add(icon_button(ui, "nav-workbench", "Open in ASN.1 workbench"))
            .clicked()
        {
            actions.push(DetailAction::OpenInWorkbench { offset });
        }
        if let Some(item) = validate
            && ui.add(primary_button("nav-validate", "Validate")).clicked()
        {
            actions.push(DetailAction::Validate { item });
        }
    });
    actions
}

/// Show one certificate, request or CRL. `index` is the item's position in its extraction.
pub fn show_item(ui: &mut Ui, item: &Item, index: usize, ctx: &DetailCtx) -> Vec<DetailAction> {
    let mut actions = Vec::new();
    // Computed once per frame; a CRL or request is not copied to get its name.
    let name = item.object.display_name();
    egui::ScrollArea::vertical()
        .id_salt(("pki-detail", index))
        .auto_shrink([false, false])
        .show(ui, |ui| match &item.object {
            PkiObject::Certificate(cert) => {
                actions = show_certificate(ui, cert, item.offset, index, ctx);
            }
            PkiObject::Csr(csr) => actions = show_csr(ui, csr, &name, item.offset, index, ctx),
            PkiObject::Crl(crl) => actions = show_crl(ui, crl, &name, item.offset, index, ctx),
        });
    actions
}

fn show_certificate(
    ui: &mut Ui,
    cert: &Certificate,
    offset: usize,
    index: usize,
    ctx: &DetailCtx,
) -> Vec<DetailAction> {
    let (now, oids) = (ctx.now, ctx.oids);
    let extras = ctx.workspace_cert;
    let title = extras.map_or_else(|| cert.display_name(), |w| escape_text(&w.name));
    header(
        ui,
        cert.role().icon(),
        &title,
        Some(status_line(cert, now)),
        Some(format!("Issued by {}", cert.issuer.display())),
    );
    let mut actions = Vec::new();
    if let Some(w) = extras {
        ui.add_space(8.0);
        workspace_card(ui, w, &mut actions);
    }
    ui.add_space(8.0);
    actions.extend(action_buttons(ui, offset, Some(index), ctx.can_resign));
    if let Some(w) = extras {
        workspace_buttons(ui, w, &mut actions);
    }
    ui.add_space(8.0);
    card(ui, |ui| {
        text_row(ui, "Subject", &cert.subject.display());
        text_row(ui, "Issuer", &cert.issuer.display());
        row(ui, "Key", |ui| {
            // The signature goes under the key when the pane is narrow.
            ui.horizontal_wrapped(|ui| {
                ui.label(cert.spki.describe());
                ui.add_space(24.0);
                ui.label(weak(ui, "Signature"));
                ui.label(signature_algorithm_name(&cert.signature_alg));
            });
        });
        mono_row(ui, "Serial", &cert.serial_hex());
        validity_bar(ui, cert, now);
        copy_row(
            ui,
            "SHA-256",
            &colon_hex(&cert.fingerprint_sha256()),
            "Copy SHA-256",
        );
        copy_row(
            ui,
            "SHA-1",
            &colon_hex(&cert.fingerprint_sha1()),
            "Copy SHA-1",
        );
    });
    extensions_section(ui, "Extensions", &cert.extensions, (index, "cert"), oids);
    actions
}

/// The name and comment, the key, the issuing CA, trust and revocation of a workspace certificate.
fn workspace_card(ui: &mut Ui, w: &WorkspaceCert, actions: &mut Vec<DetailAction>) {
    let id = w.id;
    let mut push = |action| actions.push(DetailAction::Workspace { id, action });
    card(ui, |ui| {
        row(ui, "Name", |ui| {
            // The name is edited as it is, unescaped: escaping is only for showing it (New 1).
            if let Some(name) = saved_field(ui, ("ws-cert-name", id), "Name", &w.name) {
                push(WorkspaceAction::Rename(name));
            }
        });
        row(ui, "Comment", |ui| {
            if let Some(comment) = saved_field(ui, ("ws-cert-comment", id), "Comment", &w.comment) {
                push(WorkspaceAction::Comment(comment));
            }
        });
        ui.add_space(4.0);
        match &w.key {
            Some(key) => ui.label(format!("Key: {}", escape_text(key))),
            None => ui.label(weak(ui, "Key: not in this workspace")),
        };
        if let Some(issuer) = &w.issuer {
            ui.label(format!("Issued by {}", escape_text(issuer)));
        }
        if w.is_ca {
            let mut trusted = w.trusted;
            if ui
                .checkbox(&mut trusted, "Trust this CA for validation")
                .changed()
            {
                push(WorkspaceAction::Trust(trusted));
            }
        }
        if let Some(revoked) = &w.revoked {
            ui.label(RichText::new(revoked).color(Palette::PATINA.crimson));
        }
    });
}

/// A one-line field showing `current`; what was typed is returned once, when the field loses the focus
/// with a different text (Enter or a click elsewhere).
fn saved_field(ui: &mut Ui, salt: (&str, ItemId), label: &str, current: &str) -> Option<String> {
    let key = egui::Id::NULL.with(salt);
    let mut text = ui
        .data(|d| d.get_temp::<String>(key))
        .unwrap_or_else(|| current.to_owned());
    let field = ui
        .add(egui::TextEdit::singleline(&mut text).desired_width(f32::INFINITY))
        .accessible_name(label);
    if field.has_focus() {
        ui.data_mut(|d| d.insert_temp(key, text));
        return None;
    }
    ui.data_mut(|d| d.remove::<String>(key));
    (field.lost_focus() && text != current).then_some(text)
}

/// Export, Renew, Revoke or Unrevoke, and Delete, under M2's buttons.
/// Sign…, Export… and Delete… of a workspace request or CRL, in a row under the other actions like the
/// buttons of a workspace certificate.
fn file_buttons(ui: &mut Ui, sign: bool, actions: &mut Vec<DetailAction>) {
    let mut chosen = None;
    button_row(ui, |ui| {
        if ui.add(crate::workspace::delete_button("Delete…")).clicked() {
            chosen = Some(FileAction::Delete);
        }
        if ui.add(icon_button(ui, "export", "Export…")).clicked() {
            chosen = Some(FileAction::Export);
        }
        if sign && ui.add(primary_button("sign", "Sign…")).clicked() {
            chosen = Some(FileAction::Sign);
        }
    });
    if let Some(action) = chosen {
        actions.push(DetailAction::File(action));
    }
}

fn workspace_buttons(ui: &mut Ui, w: &WorkspaceCert, actions: &mut Vec<DetailAction>) {
    let id = w.id;
    let mut chosen = None;
    button_row(ui, |ui| {
        if ui.add(crate::workspace::delete_button("Delete…")).clicked() {
            chosen = Some(WorkspaceAction::Delete);
        }
        let (label, action) = if w.revoked.is_some() {
            ("Unrevoke", WorkspaceAction::Unrevoke)
        } else {
            ("Revoke…", WorkspaceAction::Revoke)
        };
        let revoke = ui.add_enabled(w.can_revoke, icon_button(ui, "revoke", label));
        if revoke.clicked() {
            chosen = Some(action);
        }
        revoke
            .on_disabled_hover_text("The CA that issued this certificate isn't in this workspace.");
        let renew = ui.add_enabled(w.can_renew, icon_button(ui, "renew", "Renew…"));
        if renew.clicked() {
            chosen = Some(WorkspaceAction::Renew);
        }
        renew.on_disabled_hover_text(
            "To renew it, its issuer and the issuer's key (or, when it is self-signed, its own key) must be in this workspace.",
        );
        if ui.add(icon_button(ui, "export", "Export…")).clicked() {
            chosen = Some(WorkspaceAction::Export);
        }
    });
    if let Some(action) = chosen {
        actions.push(DetailAction::Workspace { id, action });
    }
}

fn show_csr(
    ui: &mut Ui,
    csr: &Csr,
    title: &str,
    offset: usize,
    index: usize,
    ctx: &DetailCtx,
) -> Vec<DetailAction> {
    let oids = ctx.oids;
    let status = match csr.verify_self_signature() {
        SigOutcome::Valid => ("valid", "Signature valid".to_string()),
        SigOutcome::Invalid => ("invalid", "Signature doesn't verify".to_string()),
        SigOutcome::Unsupported(why) => ("unsupported", why),
    };
    header(ui, "csr", title, Some(status), None);
    ui.add_space(8.0);
    let mut actions = action_buttons(ui, offset, None, ctx.can_resign);
    if let Some(sign) = ctx.file_buttons {
        file_buttons(ui, sign, &mut actions);
    }
    ui.add_space(8.0);
    card(ui, |ui| {
        text_row(ui, "Subject", &csr.subject.display());
        text_row(ui, "Key", &csr.spki.describe());
        text_row(
            ui,
            "Signature",
            &signature_algorithm_name(&csr.signature_alg),
        );
        copy_row(
            ui,
            "SHA-256",
            &colon_from_hex(&digest_hex(HashAlg::Sha256, &csr.der)),
            "Copy SHA-256",
        );
    });
    match csr.requested_extensions() {
        Ok(requested) => {
            extensions_section(ui, "Requested extensions", &requested, (index, "csr"), oids);
        }
        Err(e) => {
            ui.add_space(8.0);
            ui.label(RichText::new(e.to_string()).color(Palette::PATINA.crimson));
        }
    }
    let others: Vec<_> = csr
        .attributes
        .iter()
        .filter(|a| a.oid != oids::AT_EXTENSION_REQUEST)
        .collect();
    if !others.is_empty() {
        ui.add_space(8.0);
        ui.label(semibold("Attributes", 16.0));
        ui.add_space(4.0);
        for attribute in others {
            let dotted = attribute.oid.to_string();
            let name = oids_name(oids, &dotted);
            let value = if attribute.oid == oids::AT_CHALLENGE_PASSWORD {
                "(hidden)".to_string()
            } else {
                attribute
                    .values
                    .iter()
                    .map(|v| attribute_text(v))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            text_row(ui, &name, &value);
        }
    }
    actions
}

fn oids_name(oids: &OidRegistry, dotted: &str) -> String {
    oids.name(dotted)
        .map_or_else(|| dotted.to_string(), str::to_string)
}

/// A request attribute value for display: plain strings with anything unusual escaped, other types by size.
fn attribute_text(tlv: &[u8]) -> String {
    let (Some(&tag), Some(_)) = (tlv.first(), tlv.get(1)) else {
        return "(empty)".to_string();
    };
    let mut reader = pki_core::der_util::DerReader::new(tlv);
    let Ok(value) = reader.read() else {
        return format!("({} bytes)", tlv.len());
    };
    let text = match tag {
        0x0c => String::from_utf8(value.value.to_vec()).ok(),
        0x13 | 0x16 | 0x14 => Some(value.value.iter().map(|&b| char::from(b)).collect()),
        _ => None,
    };
    match text {
        // pki-core's escaper: controls, bidi and invisible characters and backslashes never show as they are.
        Some(text) => pki_core::escape_text(&text),
        None => format!("({} bytes)", value.value.len()),
    }
}

fn show_crl(
    ui: &mut Ui,
    crl: &Crl,
    issuer: &str,
    offset: usize,
    index: usize,
    ctx: &DetailCtx,
) -> Vec<DetailAction> {
    let (now, oids) = (ctx.now, ctx.oids);
    let status = crl_status_line(crl, now);
    header(ui, "crl", &format!("CRL from {issuer}"), Some(status), None);
    ui.add_space(8.0);
    let mut actions = action_buttons(ui, offset, None, ctx.can_resign);
    if let Some(sign) = ctx.file_buttons {
        file_buttons(ui, sign, &mut actions);
    }
    ui.add_space(8.0);
    card(ui, |ui| {
        text_row(ui, "Issuer", &crl.issuer.display());
        text_row(
            ui,
            "This update",
            &crl.this_update.format(TIME_FORMAT).to_string(),
        );
        text_row(
            ui,
            "Next update",
            &crl.next_update
                .map_or_else(|| "None".to_string(), |t| t.format(TIME_FORMAT).to_string()),
        );
        if let Some(number) = crl.crl_number() {
            text_row(ui, "CRL number", &number);
        }
        text_row(
            ui,
            "Signature",
            &signature_algorithm_name(&crl.signature_alg),
        );
        text_row(
            ui,
            "Entries",
            &match crl.entries.len() {
                1 => "1 revoked certificate".to_string(),
                n => format!("{n} revoked certificates"),
            },
        );
    });
    extensions_section(ui, "Extensions", &crl.extensions, (index, "crl"), oids);
    if !crl.entries.is_empty() {
        ui.add_space(8.0);
        ui.push_id(("crl-table", index), |ui| {
            use egui_extras::{Column, TableBuilder};
            // The serial takes what the other two columns leave, cut short with "…" (in full on hover),
            // so the table never grows wider than the detail pane.
            TableBuilder::new(ui)
                .striped(true)
                .cell_layout(Layout::left_to_right(Align::Center))
                .max_scroll_height(320.0)
                .column(Column::remainder().at_least(120.0).clip(true))
                .column(Column::exact(176.0).clip(true))
                .column(Column::exact(120.0).clip(true))
                .header(22.0, |mut header| {
                    for title in ["Serial", "Revoked on", "Reason"] {
                        header.col(|ui| {
                            ui.label(RichText::new(title).weak());
                        });
                    }
                })
                .body(|body| {
                    body.rows(20.0, crl.entries.len(), |mut row| {
                        let entry = &crl.entries[row.index()];
                        row.col(|ui| {
                            let serial = colon_hex(&entry.serial);
                            ui.add(Label::new(mono(serial.clone())).truncate())
                                .on_hover_text(serial);
                        });
                        row.col(|ui| {
                            ui.label(entry.revocation_date.format(TIME_FORMAT).to_string());
                        });
                        row.col(|ui| {
                            ui.add(Label::new(entry.reason().map_or("", |r| r.label())).truncate());
                        });
                    });
                });
        });
    }
    actions
}

/// The body for a PKCS#12 file, which can't be read here; with a workspace open it can be imported.
pub fn show_pkcs12(ui: &mut Ui, ctx: &DetailCtx) -> Vec<DetailAction> {
    ui.add_space(8.0);
    header(ui, "pkcs12-bundle", "PKCS#12 file", None, None);
    ui.add_space(8.0);
    ui.label(
        "This file is password-protected. Its structure is shown in the workbench; its certificates can't be listed here.",
    );
    ui.add_space(8.0);
    let button = icon_button(ui, "import", "Import into workspace…");
    let response = ui.add_enabled(ctx.workspace.is_some(), button);
    let response = if ctx.workspace.is_none() {
        response.on_disabled_hover_text("Open a workspace first, then import.")
    } else {
        response
    };
    if response.clicked() {
        vec![DetailAction::ImportIntoWorkspace]
    } else {
        Vec::new()
    }
}

/// Show the workbench tab's node for the object at `offset`.
pub fn open_in_workbench(app: &mut RustyApp, tab_uid: u64, offset: usize) {
    let Some(index) = app.tabs.iter().position(|t| t.uid == tab_uid) else {
        return;
    };
    app.active = Some(index);
    app.screen = Screen::Workbench;
    let tab = &mut app.tabs[index];
    tab.view = TabView::Tree;
    let node = tab.doc.as_ref().and_then(|d| d.tree().node_at(offset));
    if let Some(id) = node {
        tab.select(id);
    }
    app.mark_session_changed();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf() -> Certificate {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/pki-core/tests/data/fixtures/leaf.pem");
        let raw = std::fs::read(path).unwrap();
        let der = asn1_core::input::decode_input(&raw).unwrap().bytes;
        Certificate::from_der(&der).unwrap()
    }

    fn day(s: &str) -> DateTime<Utc> {
        chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
    }

    #[test]
    fn status_line_covers_the_three_states() {
        let c = leaf();
        assert_eq!(
            status_line(&c, day("2024-06-01")),
            ("not-yet-valid", "Not valid until 2025-01-01".to_string())
        );
        // Dates in the validity period are not a verdict: a neutral icon, never the green check.
        let now = day("2026-06-01");
        let days = (c.not_after - now).num_days();
        assert_eq!(
            status_line(&c, now),
            ("info", format!("Expires in {days} days"))
        );
        assert_eq!(
            status_line(&c, c.not_after - chrono::Duration::hours(30)),
            ("info", "Expires in 1 day".to_string())
        );
        assert_eq!(
            status_line(&c, c.not_after - chrono::Duration::hours(3)),
            ("info", "Expires today".to_string())
        );
        assert_eq!(
            status_line(&c, day("2045-01-31")),
            ("expired", "Expired 30 days ago".to_string())
        );
    }

    #[test]
    fn a_crl_in_date_has_no_green_check() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/pki-core/tests/data/fixtures/int.crl");
        let der = asn1_core::input::decode_input(&std::fs::read(path).unwrap())
            .unwrap()
            .bytes;
        let crl = Crl::from_der(&der).unwrap();
        let next = crl.next_update.unwrap();
        let (icon, text) = crl_status_line(&crl, next - chrono::Duration::days(3));
        assert_eq!((icon, text.as_str()), ("info", "Next update in 3 days"));
        assert_eq!(
            crl_status_line(&crl, next + chrono::Duration::days(1)).0,
            "expired"
        );
    }

    #[test]
    fn validity_fraction_is_clamped() {
        let c = leaf();
        assert_eq!(validity_fraction(&c, c.not_before), 0.0);
        assert_eq!(
            validity_fraction(&c, c.not_after + chrono::Duration::days(2)),
            1.0
        );
        let mid = validity_fraction(&c, c.not_before + (c.not_after - c.not_before) / 2);
        assert!((mid - 0.5).abs() < 0.01);
    }

    fn utf8_string(text: &str) -> Vec<u8> {
        let mut tlv = vec![0x0c, text.len() as u8];
        tlv.extend(text.as_bytes());
        tlv
    }

    #[test]
    fn attribute_text_escapes_hostile_characters() {
        assert_eq!(attribute_text(&utf8_string("a\u{202E}b")), r"a\E2\80\AEb");
        assert_eq!(attribute_text(&utf8_string("a\u{3164}b")), r"a\E3\85\A4b");
        assert_eq!(attribute_text(&utf8_string("a\u{0007}b")), r"a\07b");
        assert_eq!(attribute_text(&utf8_string(r"a\u{202E}b")), r"a\\u{202E}b");
        assert_eq!(attribute_text(&utf8_string("plain text")), "plain text");
    }
}
