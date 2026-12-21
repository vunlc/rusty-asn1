//! Converter: text in one binary format to text in another, live.

use super::{header, icon_button};
use crate::app::RustyApp;
use asn1_core::convert::{BinaryFormat, TextEncoding, decode_from, encode_as};
use egui::{ComboBox, RichText, TextEdit, Ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatKind {
    Hex,
    HexSpaced,
    Base64,
    Pem,
    Text,
}

impl FormatKind {
    const ALL: [FormatKind; 5] = [
        Self::Hex,
        Self::HexSpaced,
        Self::Base64,
        Self::Pem,
        Self::Text,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Hex => "Hex",
            Self::HexSpaced => "Hex (spaced)",
            Self::Base64 => "Base64",
            Self::Pem => "PEM",
            Self::Text => "Text",
        }
    }
}

const ENCODINGS: [(TextEncoding, &str); 4] = [
    (TextEncoding::Utf8, "UTF-8"),
    (TextEncoding::Utf16Le, "UTF-16LE"),
    (TextEncoding::Utf16Be, "UTF-16BE"),
    (TextEncoding::Latin1, "Latin-1"),
];

pub struct ConverterState {
    pub input: String,
    pub input_kind: FormatKind,
    pub input_encoding: TextEncoding,
    pub output_kind: FormatKind,
    pub output_encoding: TextEncoding,
    /// The PEM label of the output.
    pub label: String,
    /// Recompute the result next frame.
    dirty: bool,
    result: Converted,
}

impl Default for ConverterState {
    fn default() -> Self {
        Self {
            input: String::new(),
            input_kind: FormatKind::HexSpaced,
            input_encoding: TextEncoding::Utf8,
            output_kind: FormatKind::Base64,
            output_encoding: TextEncoding::Utf8,
            label: "DATA".into(),
            dirty: true,
            result: Converted::default(),
        }
    }
}

#[derive(Default)]
struct Converted {
    /// The decoded input.
    bytes: Vec<u8>,
    input_error: Option<String>,
    label_error: Option<String>,
    output_error: Option<String>,
    output: String,
}

/// A PEM label: 1 to 64 printable ASCII characters, none of them `-`.
pub fn label_error(label: &str) -> Option<&'static str> {
    if label.is_empty() {
        Some("Enter a label such as CERTIFICATE.")
    } else if label.len() > 64 {
        Some("The label can be at most 64 characters.")
    } else if label.contains('-') {
        Some("The label can't contain dashes.")
    } else if !label.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        Some("The label can only use printable ASCII characters.")
    } else {
        None
    }
}

fn format_of(kind: FormatKind, encoding: TextEncoding, label: &str) -> BinaryFormat {
    match kind {
        FormatKind::Hex => BinaryFormat::Hex,
        FormatKind::HexSpaced => BinaryFormat::HexSpaced,
        FormatKind::Base64 => BinaryFormat::Base64,
        FormatKind::Pem => BinaryFormat::Pem(label.to_owned()),
        FormatKind::Text => BinaryFormat::Text(encoding),
    }
}

fn convert(st: &ConverterState) -> Converted {
    let mut out = Converted::default();
    if st.input.trim().is_empty() {
        return out;
    }
    // The label of a PEM input is ignored when reading, so only the output's is checked.
    match decode_from(&st.input, &format_of(st.input_kind, st.input_encoding, "")) {
        Ok(bytes) => out.bytes = bytes,
        Err(e) => {
            out.input_error = Some(e.to_string());
            return out;
        }
    }
    if st.output_kind == FormatKind::Pem
        && let Some(e) = label_error(&st.label)
    {
        out.label_error = Some(e.to_owned());
        return out;
    }
    match encode_as(
        &out.bytes,
        &format_of(st.output_kind, st.output_encoding, &st.label),
    ) {
        Ok(text) => out.output = text,
        Err(e) => out.output_error = Some(e.to_string()),
    }
    out
}

fn format_picker(
    ui: &mut Ui,
    id: &str,
    title: &str,
    kind: &mut FormatKind,
    encoding: &mut TextEncoding,
) -> bool {
    let mut changed = false;
    let combo = ComboBox::from_id_salt(id)
        .selected_text(kind.name())
        .show_ui(ui, |ui| {
            for k in FormatKind::ALL {
                changed |= ui.selectable_value(kind, k, k.name()).changed();
            }
        });
    combo.response.accessible_name(format!("{title} format"));
    if *kind == FormatKind::Text {
        let shown = ENCODINGS
            .iter()
            .find(|(e, _)| e == encoding)
            .map_or("UTF-8", |(_, n)| n);
        let combo = ComboBox::from_id_salt((id, "encoding"))
            .selected_text(shown)
            .show_ui(ui, |ui| {
                for (e, name) in ENCODINGS {
                    changed |= ui.selectable_value(encoding, e, name).changed();
                }
            });
        combo
            .response
            .accessible_name(format!("{title} text encoding"));
    }
    changed
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut ConverterState) {
    let mut open = false;
    let can_open = !st.result.bytes.is_empty();
    header(ui, "Converter", |ui| {
        open = ui
            .add_enabled(can_open, icon_button(ui, "open", "Open in workbench"))
            .clicked();
    });
    let mut changed = false;
    let mut copy = false;
    let height = (ui.available_height() - 8.0).max(120.0);
    let rows =
        (((height - 90.0) / ui.text_style_height(&egui::TextStyle::Monospace)) as usize).max(6);
    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        ui.horizontal(|ui| {
            ui.label(RichText::new("Input").strong());
            changed |= format_picker(
                ui,
                "conv_in",
                "Input",
                &mut st.input_kind,
                &mut st.input_encoding,
            );
            if can_open {
                ui.label(RichText::new(format!("{} bytes decoded", st.result.bytes.len())).weak());
            }
        });
        if let Some(e) = &st.result.input_error {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        egui::ScrollArea::vertical()
            .id_salt("conv_in_scroll")
            .max_height(height - 60.0)
            .show(ui, |ui| {
                let edit = TextEdit::multiline(&mut st.input)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(rows)
                    .hint_text("Paste or type the data to convert");
                changed |= ui.add(edit).accessible_name("Converter input").changed();
            });

        let ui = &mut cols[1];
        ui.horizontal(|ui| {
            ui.label(RichText::new("Output").strong());
            changed |= format_picker(
                ui,
                "conv_out",
                "Output",
                &mut st.output_kind,
                &mut st.output_encoding,
            );
            if st.output_kind == FormatKind::Pem {
                ui.label("Label");
                changed |= ui
                    .add(TextEdit::singleline(&mut st.label).desired_width(140.0))
                    .accessible_name("PEM label")
                    .changed();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                copy = ui
                    .add_enabled(
                        !st.result.output.is_empty(),
                        icon_button(ui, "copy", "Copy"),
                    )
                    .clicked();
            });
        });
        for e in [&st.result.label_error, &st.result.output_error]
            .into_iter()
            .flatten()
        {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        egui::ScrollArea::vertical()
            .id_salt("conv_out_scroll")
            .max_height(height - 60.0)
            .show(ui, |ui| {
                let mut shown = st.result.output.as_str();
                let edit = TextEdit::multiline(&mut shown)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(rows)
                    // A read-only box takes no fill from the theme: give it the input's.
                    .background_color(ui.visuals().text_edit_bg_color());
                ui.add(edit).accessible_name("Converter output");
            });
    });
    if changed || st.dirty {
        st.dirty = false;
        st.result = convert(st);
    }
    if copy {
        ui.ctx().copy_text(st.result.output.clone());
        app.toast("Copied");
    }
    if open {
        open_converted(app, st);
    }
}

/// Open the decoded bytes as a new tab. Key material stays marked as private, so it never reaches the session file.
fn open_converted(app: &mut RustyApp, st: &ConverterState) {
    let pem_labels = asn1_core::input::decode_input(st.input.as_bytes())
        .map(|d| d.pem_labels)
        .unwrap_or_default();
    let private = st.input.contains("PRIVATE KEY")
        || pem_labels.iter().any(|l| l.contains("PRIVATE KEY"))
        || (st.output_kind == FormatKind::Pem && st.label.contains("PRIVATE KEY"));
    app.open_bytes("Converted".into(), st.result.bytes.clone(), None);
    if let Some(tab) = app.tabs.last_mut() {
        tab.derived_private |= private;
        if st.input_kind == FormatKind::Pem && tab.doc.is_some() {
            tab.pem_labels = pem_labels;
        }
    }
    app.mark_session_changed();
}
