//! Typed value editors for primitive elements: widget state, validation and the bytes they commit.

use asn1_core::convert::{BinaryFormat, decode_from};
use asn1_core::encode::{EncodeError, ValueInput, encode_value, value_input_for};
use asn1_core::oid::OidRegistry;
use asn1_core::tag::{Tag, TagClass};
use asn1_core::tree::Node;
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use egui::{FontId, RichText, Sense, TextEdit, Ui, vec2};

/// Primitive values above this many bytes are not edited in the details pane.
pub const MAX_EDIT_BYTES: usize = 64 * 1024;
pub const INTEGER_HELP: &str = "Hex is two's complement: 0xFF is −1, 0x00FF is 255.";
const DATE_FORMAT: &str = "%Y-%m-%d";
const TIME_FORMAT: &str = "%H:%M:%S";
/// Results shown by the OID search.
const OID_SEARCH_LIMIT: usize = 30;

/// The string types the editor can write, and retag between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringKind {
    Utf8,
    Printable,
    Ia5,
    Visible,
    Numeric,
    Bmp,
}

impl StringKind {
    pub const ALL: [StringKind; 6] = [
        StringKind::Utf8,
        StringKind::Printable,
        StringKind::Ia5,
        StringKind::Visible,
        StringKind::Numeric,
        StringKind::Bmp,
    ];

    pub fn tag_number(self) -> u32 {
        match self {
            StringKind::Utf8 => 12,
            StringKind::Printable => 19,
            StringKind::Ia5 => 22,
            StringKind::Visible => 26,
            StringKind::Numeric => 18,
            StringKind::Bmp => 30,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            StringKind::Utf8 => "UTF8String",
            StringKind::Printable => "PrintableString",
            StringKind::Ia5 => "IA5String",
            StringKind::Visible => "VisibleString",
            StringKind::Numeric => "NumericString",
            StringKind::Bmp => "BMPString",
        }
    }

    fn input(self, text: String) -> ValueInput {
        match self {
            StringKind::Utf8 => ValueInput::Utf8(text),
            StringKind::Printable => ValueInput::Printable(text),
            StringKind::Ia5 => ValueInput::Ia5(text),
            StringKind::Visible => ValueInput::Visible(text),
            StringKind::Numeric => ValueInput::Numeric(text),
            StringKind::Bmp => ValueInput::Bmp(text),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeKind {
    Utc,
    Generalized,
}

/// The widget state of one value editor, plus the error from the last validation.
#[derive(Debug, Clone, PartialEq)]
pub enum EditorState {
    /// Decimal, or `0x` hex.
    Integer {
        text: String,
        error: Option<String>,
    },
    Boolean {
        value: bool,
    },
    /// Dotted form; `query` is the text of the name search.
    Oid {
        text: String,
        query: String,
        error: Option<String>,
    },
    /// `original` is the type the element had, so a change of `kind` retags it.
    String {
        kind: StringKind,
        original: StringKind,
        text: String,
        error: Option<String>,
    },
    /// UTC date `YYYY-MM-DD` and time `HH:MM:SS`.
    Time {
        kind: TimeKind,
        date: String,
        time: String,
        error: Option<String>,
    },
    BitString {
        unused: u8,
        hex: String,
        error: Option<String>,
    },
    Raw {
        hex: String,
        error: Option<String>,
    },
    Null,
    /// Content too large to edit here.
    TooLarge {
        len: usize,
    },
}

/// Uppercase hex, a space between bytes and 16 bytes per line.
pub fn spaced_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(if i % 16 == 0 { '\n' } else { ' ' });
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}

/// The editor for an existing element's content.
pub fn editor_for(node: &Node, content: &[u8]) -> EditorState {
    editor_for_tag(&node.tag, content)
}

/// The editor for content under `tag`; anything without a typed editor gets a hex editor.
pub fn editor_for_tag(tag: &Tag, content: &[u8]) -> EditorState {
    if content.len() > MAX_EDIT_BYTES {
        return EditorState::TooLarge { len: content.len() };
    }
    let string = |kind: StringKind, text: String| EditorState::String {
        kind,
        original: kind,
        text,
        error: None,
    };
    let time = |kind: TimeKind, dt: NaiveDateTime| EditorState::Time {
        kind,
        date: dt.format(DATE_FORMAT).to_string(),
        time: dt.format(TIME_FORMAT).to_string(),
        error: None,
    };
    match value_input_for(tag, content) {
        ValueInput::Integer(text) => EditorState::Integer { text, error: None },
        ValueInput::Boolean(value) => EditorState::Boolean { value },
        ValueInput::Oid(text) => EditorState::Oid {
            text,
            query: String::new(),
            error: None,
        },
        ValueInput::Utf8(s) => string(StringKind::Utf8, s),
        ValueInput::Printable(s) => string(StringKind::Printable, s),
        ValueInput::Ia5(s) => string(StringKind::Ia5, s),
        ValueInput::Visible(s) => string(StringKind::Visible, s),
        ValueInput::Numeric(s) => string(StringKind::Numeric, s),
        ValueInput::Bmp(s) => string(StringKind::Bmp, s),
        ValueInput::UtcTime(dt) => time(TimeKind::Utc, dt),
        ValueInput::GeneralizedTime(dt) => time(TimeKind::Generalized, dt),
        ValueInput::BitString { unused, bytes } => EditorState::BitString {
            unused,
            hex: spaced_hex(&bytes),
            error: None,
        },
        ValueInput::Raw(bytes) => EditorState::Raw {
            hex: spaced_hex(&bytes),
            error: None,
        },
        ValueInput::Null => EditorState::Null,
    }
}

/// `text` as a sentence: capitalised, ending with a full stop.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let mut out: String = chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default();
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

fn encode_error(e: EncodeError) -> String {
    match e {
        EncodeError::Oid(detail) => sentence(&detail),
        other => sentence(&other.to_string()),
    }
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    decode_from(text, &BinaryFormat::HexSpaced).map_err(|e| e.to_string())
}

pub fn too_large_message(len: usize) -> String {
    format!("This value is {len} bytes, too large to edit here. Use Save element as… to export it.")
}

/// The content bytes the editor's value encodes to, or why it can't be encoded.
pub fn commit(state: &EditorState) -> Result<Vec<u8>, String> {
    let input = match state {
        EditorState::Integer { text, .. } => ValueInput::Integer(text.clone()),
        EditorState::Boolean { value } => ValueInput::Boolean(*value),
        EditorState::Oid { text, .. } => ValueInput::Oid(text.trim().to_owned()),
        EditorState::String { kind, text, .. } => kind.input(text.clone()),
        EditorState::Time {
            kind, date, time, ..
        } => {
            let date = NaiveDate::parse_from_str(date.trim(), DATE_FORMAT)
                .map_err(|_| "Enter the date as YYYY-MM-DD.".to_owned())?;
            let time = NaiveTime::parse_from_str(time.trim(), TIME_FORMAT)
                .map_err(|_| "Enter the time as HH:MM:SS.".to_owned())?;
            let dt = date.and_time(time);
            match kind {
                TimeKind::Utc => ValueInput::UtcTime(dt),
                TimeKind::Generalized => ValueInput::GeneralizedTime(dt),
            }
        }
        EditorState::BitString { unused, hex, .. } => ValueInput::BitString {
            unused: *unused,
            bytes: decode_hex(hex)?,
        },
        EditorState::Raw { hex, .. } => ValueInput::Raw(decode_hex(hex)?),
        EditorState::Null => ValueInput::Null,
        EditorState::TooLarge { len } => return Err(too_large_message(*len)),
    };
    encode_value(&input).map_err(encode_error)
}

/// The tag a string editor retags its element to, when the user picked another string type.
pub fn retag(state: &EditorState) -> Option<Tag> {
    match state {
        EditorState::String { kind, original, .. } if kind != original => Some(Tag {
            class: TagClass::Universal,
            constructed: false,
            number: kind.tag_number(),
        }),
        _ => None,
    }
}

impl EditorState {
    /// Re-check the value and remember the error, if any.
    pub fn validate(&mut self) {
        let result = commit(self).err();
        match self {
            EditorState::Integer { error, .. }
            | EditorState::Oid { error, .. }
            | EditorState::String { error, .. }
            | EditorState::Time { error, .. }
            | EditorState::BitString { error, .. }
            | EditorState::Raw { error, .. } => *error = result,
            EditorState::Boolean { .. } | EditorState::Null | EditorState::TooLarge { .. } => {}
        }
    }

    /// The error from the last validation.
    pub fn error(&self) -> Option<&str> {
        match self {
            EditorState::Integer { error, .. }
            | EditorState::Oid { error, .. }
            | EditorState::String { error, .. }
            | EditorState::Time { error, .. }
            | EditorState::BitString { error, .. }
            | EditorState::Raw { error, .. } => error.as_deref(),
            EditorState::Boolean { .. } | EditorState::Null | EditorState::TooLarge { .. } => None,
        }
    }

    /// Whether there is anything to edit.
    pub fn is_editable(&self) -> bool {
        !matches!(self, EditorState::Null | EditorState::TooLarge { .. })
    }
}

fn mono() -> FontId {
    FontId::monospace(13.0)
}

fn single_line(ui: &mut Ui, text: &mut String, name: &str, width: f32) -> egui::Response {
    ui.add(TextEdit::singleline(text).font(mono()).desired_width(width))
        .accessible_name(name)
}

fn multi_line(ui: &mut Ui, text: &mut String, name: &str) -> egui::Response {
    let rows = text.lines().count().clamp(2, 8);
    ui.add(
        TextEdit::multiline(text)
            .font(mono())
            .desired_width(f32::INFINITY)
            .desired_rows(rows),
    )
    .accessible_name(name)
}

/// An on/off switch.
fn switch(ui: &mut Ui, on: &mut bool, name: &str) -> egui::Response {
    let size = vec2(2.0, 1.0) * ui.spacing().interact_size.y;
    let (rect, mut response) = ui.allocate_exact_size(size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::CheckBox, ui.is_enabled(), *on, name)
    });
    let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
    let visuals = ui.style().interact_selectable(&response, *on);
    let radius = 0.5 * rect.height();
    let fill = if *on {
        ui.visuals().selection.bg_fill
    } else {
        visuals.bg_fill
    };
    ui.painter().rect(
        rect.expand(visuals.expansion),
        radius,
        fill,
        visuals.bg_stroke,
        egui::StrokeKind::Inside,
    );
    let x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    ui.painter().circle(
        egui::pos2(x, rect.center().y),
        0.75 * radius,
        egui::Color32::WHITE,
        visuals.fg_stroke,
    );
    response
}

/// Draw the editor. Returns whether the value changed; the state is re-validated when it did.
pub fn show_editor(ui: &mut Ui, state: &mut EditorState, oids: &OidRegistry) -> bool {
    let mut changed = false;
    let width = ui.available_width().min(420.0);
    match state {
        EditorState::Integer { text, .. } => {
            changed |= single_line(ui, text, "Value", width).changed();
            ui.label(RichText::new(INTEGER_HELP).weak().size(12.0));
        }
        EditorState::Boolean { value } => {
            ui.horizontal(|ui| {
                changed |= switch(ui, value, "Value").changed();
                ui.label(if *value { "TRUE" } else { "FALSE" });
            });
        }
        EditorState::Oid { text, query, .. } => {
            ui.horizontal(|ui| {
                changed |= single_line(ui, text, "Value", (width - 40.0).max(120.0)).changed();
                changed |= oid_search(ui, text, query, oids);
            });
            let name = oids.name(text.trim()).unwrap_or("Unknown OID");
            ui.label(RichText::new(name).weak());
        }
        EditorState::String { kind, text, .. } => {
            ui.horizontal(|ui| {
                ui.label("Type");
                let combo = egui::ComboBox::from_id_salt("string_kind")
                    .selected_text(kind.name())
                    .show_ui(ui, |ui| {
                        for k in StringKind::ALL {
                            changed |= ui.selectable_value(kind, k, k.name()).changed();
                        }
                    });
                combo.response.accessible_name("String type");
            });
            if text.contains('\n') {
                changed |= multi_line(ui, text, "Value").changed();
            } else {
                changed |= single_line(ui, text, "Value", width).changed();
            }
        }
        EditorState::Time { date, time, .. } => {
            ui.horizontal(|ui| {
                changed |= single_line(ui, date, "Date", 110.0).changed();
                changed |= single_line(ui, time, "Time", 80.0).changed();
                ui.label(RichText::new("UTC").weak());
            });
        }
        EditorState::BitString { unused, hex, .. } => {
            ui.horizontal(|ui| {
                ui.label("Unused bits");
                changed |= ui
                    .add(egui::DragValue::new(unused).range(0..=7))
                    .accessible_name("Unused bits")
                    .changed();
            });
            changed |= multi_line(ui, hex, "Value").changed();
        }
        EditorState::Raw { hex, .. } => {
            changed |= multi_line(ui, hex, "Value").changed();
        }
        EditorState::Null => {
            ui.label(RichText::new("NULL has no value.").weak());
        }
        EditorState::TooLarge { len } => {
            ui.label(too_large_message(*len));
        }
    }
    if changed {
        state.validate();
    }
    changed
}

/// The search button next to an OID field: finds OIDs by name or number and fills the field.
fn oid_search(ui: &mut Ui, text: &mut String, query: &mut String, oids: &OidRegistry) -> bool {
    let image =
        egui::Image::new(crate::icons::ui(ui.ctx(), "search")).fit_to_exact_size(vec2(14.0, 14.0));
    let mut picked = None;
    let config = egui::containers::menu::MenuConfig::new()
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    let (response, _) = egui::containers::menu::MenuButton::from_button(egui::Button::image(
        image.alt_text("Find OID"),
    ))
    .config(config)
    .ui(ui, |ui| {
        ui.set_min_width(320.0);
        ui.add(TextEdit::singleline(query).desired_width(300.0))
            .accessible_name("Find OID")
            .request_focus();
        if query.trim().is_empty() {
            return;
        }
        egui::ScrollArea::vertical()
            .max_height(240.0)
            .show(ui, |ui| {
                let hits = oids.search(query.trim(), OID_SEARCH_LIMIT);
                if hits.is_empty() {
                    ui.weak("No matches");
                }
                for (dotted, name, _) in hits {
                    if ui.button(format!("{name}  {dotted}")).clicked() {
                        picked = Some(dotted);
                        ui.close();
                    }
                }
            });
    });
    response.on_hover_text("Find OID");
    match picked {
        Some(dotted) => {
            *text = dotted;
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn editor(hex: &str) -> EditorState {
        let node_bytes = asn1_core::input::decode_text(hex).unwrap().bytes;
        let t = asn1_core::parse::parse(&node_bytes).unwrap();
        let n = t.node(0);
        editor_for(n, &node_bytes[n.content_start..n.content_end])
    }

    #[test]
    fn integer_editor_commits_and_validates() {
        let node_bytes = asn1_core::input::decode_text("02 01 2A").unwrap().bytes;
        let t = asn1_core::parse::parse(&node_bytes).unwrap();
        let mut st = editor_for(t.node(0), &node_bytes[2..]);
        if let EditorState::Integer { text, .. } = &mut st {
            *text = "0x0100".into()
        } else {
            panic!()
        }
        assert_eq!(commit(&st).unwrap(), vec![0x01, 0x00]);
        if let EditorState::Integer { text, .. } = &mut st {
            *text = "12a".into()
        }
        assert!(commit(&st).is_err());
    }

    #[test]
    fn integer_starts_as_decimal_and_reports_error_as_sentence() {
        let mut st = editor("02 01 2A");
        assert_eq!(
            st,
            EditorState::Integer {
                text: "42".into(),
                error: None
            }
        );
        if let EditorState::Integer { text, .. } = &mut st {
            *text = "x".into()
        }
        st.validate();
        let error = st.error().unwrap();
        assert!(
            error.starts_with("INTEGER must be") && error.ends_with('.'),
            "{error}"
        );
    }

    #[test]
    fn boolean_commits() {
        let mut st = editor("01 01 00");
        assert_eq!(commit(&st).unwrap(), vec![0x00]);
        if let EditorState::Boolean { value } = &mut st {
            *value = true
        } else {
            panic!()
        }
        assert_eq!(commit(&st).unwrap(), vec![0xFF]);
    }

    #[test]
    fn oid_valid_and_invalid() {
        let mut st = editor("06 03 55 04 03");
        assert!(matches!(&st, EditorState::Oid { text, .. } if text == "2.5.4.3"));
        if let EditorState::Oid { text, .. } = &mut st {
            *text = "1.2.840.113549".into()
        }
        assert_eq!(
            commit(&st).unwrap(),
            vec![0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]
        );
        if let EditorState::Oid { text, .. } = &mut st {
            *text = "1".into()
        }
        st.validate();
        assert_eq!(st.error(), Some("OID must have at least two arcs."));
        if let EditorState::Oid { text, .. } = &mut st {
            *text = "1.2.x".into()
        }
        assert_eq!(commit(&st).unwrap_err(), "Arc is not a number.");
    }

    #[test]
    fn utc_time_commits_and_checks_range() {
        let mut st = editor("17 0D 32 34 30 31 33 31 31 32 30 30 30 30 5A");
        assert!(
            matches!(&st, EditorState::Time { kind: TimeKind::Utc, date, time, .. } if date == "2024-01-31" && time == "12:00:00")
        );
        if let EditorState::Time { date, .. } = &mut st {
            *date = "2049-12-31".into()
        }
        assert_eq!(commit(&st).unwrap(), b"491231120000Z");
        if let EditorState::Time { date, .. } = &mut st {
            *date = "2050-01-01".into()
        }
        assert_eq!(
            commit(&st).unwrap_err(),
            "UTCTime allows years 1950–2049 only."
        );
        if let EditorState::Time { date, .. } = &mut st {
            *date = "31/01/2024".into()
        }
        assert_eq!(commit(&st).unwrap_err(), "Enter the date as YYYY-MM-DD.");
        if let EditorState::Time { date, time, .. } = &mut st {
            *date = "2024-01-31".into();
            *time = "25:00".into();
        }
        assert_eq!(commit(&st).unwrap_err(), "Enter the time as HH:MM:SS.");
    }

    #[test]
    fn generalized_time_commits() {
        let mut st = editor_for_tag(
            &Tag {
                class: TagClass::Universal,
                constructed: false,
                number: 24,
            },
            b"20491231235958Z",
        );
        assert!(matches!(
            st,
            EditorState::Time {
                kind: TimeKind::Generalized,
                ..
            }
        ));
        if let EditorState::Time { date, .. } = &mut st {
            *date = "2100-02-03".into()
        }
        assert_eq!(commit(&st).unwrap(), b"21000203235958Z");
    }

    #[test]
    fn printable_string_rejects_invalid_chars_and_retags() {
        let mut st = editor("13 02 48 69");
        assert!(
            matches!(&st, EditorState::String { kind: StringKind::Printable, text, .. } if text == "Hi")
        );
        assert_eq!(retag(&st), None);
        if let EditorState::String { text, .. } = &mut st {
            *text = "a@b".into()
        }
        st.validate();
        assert!(st.error().unwrap().starts_with("PrintableString allows"));
        if let EditorState::String { kind, .. } = &mut st {
            *kind = StringKind::Utf8
        }
        assert_eq!(commit(&st).unwrap(), b"a@b");
        assert_eq!(retag(&st).map(|t| t.number), Some(12));
    }

    #[test]
    fn bit_string_rejects_unused_above_seven() {
        let mut st = editor("03 02 04 F0");
        assert!(matches!(&st, EditorState::BitString { unused: 4, hex, .. } if hex == "F0"));
        assert_eq!(commit(&st).unwrap(), vec![0x04, 0xF0]);
        if let EditorState::BitString { unused, .. } = &mut st {
            *unused = 8
        }
        assert_eq!(
            commit(&st).unwrap_err(),
            "BIT STRING unused bits must be 0–7."
        );
    }

    #[test]
    fn raw_hex_commits_and_rejects_bad_hex() {
        let mut st = editor("04 03 01 02 03");
        assert!(matches!(&st, EditorState::Raw { hex, .. } if hex == "01 02 03"));
        if let EditorState::Raw { hex, .. } = &mut st {
            *hex = "ab cd\nEF".into()
        }
        assert_eq!(commit(&st).unwrap(), vec![0xAB, 0xCD, 0xEF]);
        if let EditorState::Raw { hex, .. } = &mut st {
            *hex = "ABC".into()
        }
        assert!(commit(&st).is_err());
        if let EditorState::Raw { hex, .. } = &mut st {
            *hex = String::new()
        }
        assert_eq!(commit(&st).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn large_content_is_not_formatted() {
        let content = vec![0u8; MAX_EDIT_BYTES + 1];
        let st = editor_for_tag(
            &Tag {
                class: TagClass::Universal,
                constructed: false,
                number: 4,
            },
            &content,
        );
        assert_eq!(
            st,
            EditorState::TooLarge {
                len: MAX_EDIT_BYTES + 1
            }
        );
        assert_eq!(
            commit(&st).unwrap_err(),
            "This value is 65537 bytes, too large to edit here. Use Save element as… to export it."
        );
    }

    #[test]
    fn spaced_hex_breaks_lines_every_sixteen_bytes() {
        let text = spaced_hex(&[0xAB; 17]);
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with("\nAB"));
    }
}
