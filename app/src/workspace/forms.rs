//! Form pieces shared by the New certificate panel and the template editor: subject rows, the extension
//! editor and the validity editor.
//!
//! Each editor returns whether it changed anything this frame. The extension editor edits the check boxes
//! and radios in the `ExtensionSpec` directly; the text fields live in an [`ExtText`], and
//! [`ExtText::apply_to`] checks them and writes them into the spec (on Next, Create and Save).

use egui::{Button, ComboBox, DragValue, Response, RichText, TextEdit, Ui, vec2};
use pki_core::ext::KeyUsage;
use pki_core::spec::SpecError;
use pki_core::spec::extensions::{
    BasicConstraintsSpec, ExtensionSpec, KeyUsageBit, PolicySpec, parse_general_name, parse_subtree,
};
use pki_core::spec::subject::{SUBJECT_ATTRIBUTES, SubjectRow};
use pki_core::spec::template::{ValiditySpec, ValidityUnit};

/// The key usage bits in RFC 5280 bit order.
const KEY_USAGES: [KeyUsageBit; 9] = [
    KeyUsageBit::DigitalSignature,
    KeyUsageBit::NonRepudiation,
    KeyUsageBit::KeyEncipherment,
    KeyUsageBit::DataEncipherment,
    KeyUsageBit::KeyAgreement,
    KeyUsageBit::KeyCertSign,
    KeyUsageBit::CrlSign,
    KeyUsageBit::EncipherOnly,
    KeyUsageBit::DecipherOnly,
];

/// A key usage bit as the key usage list words it ("Non-repudiation").
pub fn key_usage_label(bit: KeyUsageBit) -> &'static str {
    let index = KEY_USAGES.iter().position(|b| *b == bit).unwrap_or(0);
    KeyUsage(1 << index).labels()[0]
}

/// The key purposes offered as check boxes: (name in the spec, label).
const NAMED_EKUS: [(&str, &str); 6] = [
    ("serverAuth", "TLS server (serverAuth)"),
    ("clientAuth", "TLS client (clientAuth)"),
    ("codeSigning", "Code signing"),
    ("emailProtection", "Email protection"),
    ("timeStamping", "Time stamping"),
    ("OCSPSigning", "OCSP signing"),
];

/// The common name copied into the subject alternative names.
const COPY_CN: &str = "DNS:copycn";

/// The text fields of the extension editor, one entry per line. `policies` lines are `OID [CPS URI]`.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct ExtText {
    pub san: String,
    pub other_eku: String,
    pub crldp: String,
    pub ocsp: String,
    pub ca_issuers: String,
    pub policies: String,
    pub permitted: String,
    pub excluded: String,
    /// The CA path length; empty means no limit.
    pub path_len: String,
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty())
}

fn joined<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    items
        .into_iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("\n")
}

fn spec_error(field: &'static str, message: impl Into<String>) -> SpecError {
    SpecError {
        field,
        message: message.into(),
    }
}

/// A dotted OID such as 1.3.6.1.5.5.7.3.1: at least two numeric arcs, the first 0, 1 or 2.
fn is_dotted_oid(text: &str) -> bool {
    let arcs: Vec<&str> = text.split('.').collect();
    arcs.len() >= 2
        && arcs
            .iter()
            .all(|a| !a.is_empty() && a.len() <= 19 && a.bytes().all(|b| b.is_ascii_digit()))
        && matches!(arcs[0], "0" | "1" | "2")
}

fn uris(field: &'static str, text: &str) -> Result<Vec<String>, SpecError> {
    lines(text)
        .map(|uri| {
            parse_general_name(&format!("URI:{uri}"))
                .map(|_| uri.to_string())
                .map_err(|m| spec_error(field, m))
        })
        .collect()
}

fn subtrees(text: &str) -> Result<Vec<String>, SpecError> {
    lines(text)
        .map(|entry| {
            parse_subtree(entry)
                .map(|_| entry.to_string())
                .map_err(|m| spec_error("Name constraints", m))
        })
        .collect()
}

impl ExtText {
    pub fn from_spec(spec: &ExtensionSpec) -> ExtText {
        let named = |e: &&String| NAMED_EKUS.iter().any(|(n, _)| *n == e.trim());
        ExtText {
            san: joined(&spec.subject_alt_names),
            other_eku: joined(spec.extended_key_usage.iter().filter(|e| !named(e))),
            crldp: joined(&spec.crl_distribution_points),
            ocsp: joined(&spec.ocsp),
            ca_issuers: joined(&spec.ca_issuers),
            policies: spec
                .policies
                .iter()
                .map(|p| match &p.cps {
                    Some(cps) => format!("{} {cps}", p.oid),
                    None => p.oid.clone(),
                })
                .collect::<Vec<_>>()
                .join("\n"),
            permitted: joined(&spec.permitted_subtrees),
            excluded: joined(&spec.excluded_subtrees),
            path_len: match spec.basic_constraints {
                BasicConstraintsSpec::Ca { path_len: Some(n) } => n.to_string(),
                _ => String::new(),
            },
        }
    }

    /// Check every line and write the text fields into `spec`. On an error `spec` is left as it was.
    pub fn apply_to(&self, spec: &mut ExtensionSpec) -> Result<(), SpecError> {
        let mut out = spec.clone();
        if let BasicConstraintsSpec::Ca { .. } = out.basic_constraints {
            let text = self.path_len.trim();
            let path_len = if text.is_empty() {
                None
            } else {
                Some(text.parse::<u8>().map_err(|_| {
                    spec_error(
                        "Basic constraints",
                        "The path length is a whole number from 0 to 255, or empty for no limit.",
                    )
                })?)
            };
            out.basic_constraints = BasicConstraintsSpec::Ca { path_len };
        }

        let mut ekus: Vec<String> = out
            .extended_key_usage
            .iter()
            .filter(|e| NAMED_EKUS.iter().any(|(n, _)| *n == e.trim()))
            .cloned()
            .collect();
        for other in lines(&self.other_eku) {
            let known = NAMED_EKUS.iter().any(|(n, _)| *n == other);
            if !known && !is_dotted_oid(other) {
                return Err(spec_error(
                    "Extended key usage",
                    format!(
                        "\"{other}\" isn't a key purpose Rusty ASN.1 knows. Use a dotted OID instead."
                    ),
                ));
            }
            if !ekus.iter().any(|e| e == other) {
                ekus.push(other.to_string());
            }
        }
        out.extended_key_usage = ekus;

        out.subject_alt_names = lines(&self.san)
            .map(|entry| {
                if entry == COPY_CN {
                    return Ok(entry.to_string());
                }
                parse_general_name(entry)
                    .map(|_| entry.to_string())
                    .map_err(|m| spec_error("Subject alternative names", m))
            })
            .collect::<Result<_, _>>()?;
        out.crl_distribution_points = uris("CRL distribution points", &self.crldp)?;
        out.ocsp = uris("OCSP responders", &self.ocsp)?;
        out.ca_issuers = uris("CA issuers", &self.ca_issuers)?;
        out.policies = lines(&self.policies)
            .map(|line| {
                let mut parts = line.split_whitespace();
                let oid = parts.next().unwrap_or_default();
                let cps = parts.next();
                if parts.next().is_some() {
                    return Err(spec_error(
                        "Certificate policies",
                        format!("\"{line}\" has too many parts. Write an OID, then optionally a CPS URI."),
                    ));
                }
                if !is_dotted_oid(oid) {
                    return Err(spec_error(
                        "Certificate policies",
                        format!("\"{oid}\" isn't a dotted OID, such as 2.5.29.32.0."),
                    ));
                }
                if cps.is_some_and(|c| !c.is_ascii()) {
                    return Err(spec_error(
                        "Certificate policies",
                        "A policy's CPS address can only use ASCII characters.",
                    ));
                }
                Ok(PolicySpec {
                    oid: oid.to_string(),
                    cps: cps.map(str::to_string),
                })
            })
            .collect::<Result<_, _>>()?;
        out.permitted_subtrees = subtrees(&self.permitted)?;
        out.excluded_subtrees = subtrees(&self.excluded)?;
        *spec = out;
        Ok(())
    }
}

/// A small weak label above a field; returns its response, for `labelled_by`.
pub fn field_label(ui: &mut Ui, text: &str) -> Response {
    let weak = ui.visuals().weak_text_color();
    ui.label(RichText::new(text).color(weak))
}

/// A section heading inside the extension editor.
fn section(ui: &mut Ui, text: &str) -> Response {
    ui.add_space(10.0);
    let strong = ui.visuals().strong_text_color();
    ui.label(RichText::new(text).strong().color(strong))
}

fn short_name(attr: &str) -> String {
    SUBJECT_ATTRIBUTES
        .iter()
        .find(|(short, ..)| short.eq_ignore_ascii_case(attr.trim()))
        .map_or_else(|| attr.to_string(), |(short, ..)| (*short).to_string())
}

fn attr_label(attr: &str) -> String {
    SUBJECT_ATTRIBUTES
        .iter()
        .find(|(short, ..)| short.eq_ignore_ascii_case(attr.trim()))
        .map_or_else(|| attr.to_string(), |(_, label, ..)| (*label).to_string())
}

/// The subject rows: an attribute combo, the value and a remove button per row, then `+ Add attribute`.
pub fn subject_rows(ui: &mut Ui, rows: &mut Vec<SubjectRow>) -> bool {
    let mut changed = false;
    let mut remove = None;
    let value_width =
        (ui.available_width() - 70.0 - 2.0 * ui.spacing().item_spacing.x - 28.0).max(80.0);
    for (i, row) in rows.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            let combo = ComboBox::from_id_salt(("subject_attr", i))
                .width(70.0)
                .selected_text(RichText::new(short_name(&row.attr)).monospace())
                .show_ui(ui, |ui| {
                    for (short, label, ..) in SUBJECT_ATTRIBUTES {
                        let selected = short.eq_ignore_ascii_case(row.attr.trim());
                        if ui
                            .selectable_label(selected, format!("{short} — {label}"))
                            .clicked()
                            && !selected
                        {
                            row.attr = short.to_string();
                            changed = true;
                        }
                    }
                });
            combo.response.on_hover_text("Attribute");
            let field = ui
                .add(TextEdit::singleline(&mut row.value).desired_width(value_width))
                .accessible_name(attr_label(&row.attr));
            changed |= field.changed();
            if ui
                .add(Button::new("—").frame(false))
                .on_hover_text("Remove")
                .clicked()
            {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        rows.remove(i);
        changed = true;
    }
    ui.horizontal(|ui| {
        ui.add_space(70.0 + ui.spacing().item_spacing.x);
        let link = RichText::new("+ Add attribute").color(crate::theme::Palette::PATINA.steel);
        if ui.add(Button::new(link).frame(false)).clicked() {
            let next = SUBJECT_ATTRIBUTES
                .iter()
                .map(|(short, ..)| *short)
                .find(|short| !rows.iter().any(|r| r.attr.eq_ignore_ascii_case(short)))
                .unwrap_or("CN");
            rows.push(SubjectRow::new(next, ""));
            changed = true;
        }
    });
    changed
}

/// A multi-line field with a heading that names it.
fn lines_field(ui: &mut Ui, heading: &str, text: &mut String, hint: &str) -> bool {
    let label = section(ui, heading);
    ui.add(
        TextEdit::multiline(text)
            .desired_rows(2)
            .desired_width(f32::INFINITY)
            .hint_text(hint),
    )
    .labelled_by(label.id)
    .changed()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BcChoice {
    Omit,
    NotCa,
    Ca,
}

fn basic_constraints(ui: &mut Ui, spec: &mut ExtensionSpec, text: &mut ExtText) -> bool {
    let mut changed = false;
    section(ui, "Basic constraints");
    let before = match spec.basic_constraints {
        BasicConstraintsSpec::Omit => BcChoice::Omit,
        BasicConstraintsSpec::NotCa => BcChoice::NotCa,
        BasicConstraintsSpec::Ca { .. } => BcChoice::Ca,
    };
    let mut choice = before;
    ui.horizontal(|ui| {
        ui.radio_value(&mut choice, BcChoice::Omit, "Not included");
        ui.radio_value(&mut choice, BcChoice::NotCa, "Not a CA");
        ui.radio_value(&mut choice, BcChoice::Ca, "CA");
    });
    if choice != before {
        spec.basic_constraints = match choice {
            BcChoice::Omit => BasicConstraintsSpec::Omit,
            BcChoice::NotCa => BasicConstraintsSpec::NotCa,
            BcChoice::Ca => BasicConstraintsSpec::Ca {
                path_len: text.path_len.trim().parse().ok(),
            },
        };
        changed = true;
    }
    ui.horizontal(|ui| {
        if choice == BcChoice::Ca {
            let label = ui.label("Path length");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut text.path_len)
                        .desired_width(60.0)
                        .hint_text("No limit"),
                )
                .labelled_by(label.id)
                .changed();
        }
        changed |= ui
            .add_enabled(
                choice != BcChoice::Omit,
                egui::Checkbox::new(&mut spec.basic_constraints_critical, "Critical"),
            )
            .changed();
    });
    changed
}

fn key_usage(ui: &mut Ui, spec: &mut ExtensionSpec) -> bool {
    let mut changed = false;
    section(ui, "Key usage");
    let mut set: Vec<bool> = KEY_USAGES
        .iter()
        .map(|b| spec.key_usage.contains(b))
        .collect();
    egui::Grid::new("key_usage_grid")
        .num_columns(2)
        .spacing(vec2(16.0, 4.0))
        .show(ui, |ui| {
            for (bit, on) in set.iter_mut().enumerate() {
                let label = KeyUsage(1 << bit).labels()[0];
                changed |= ui.checkbox(on, label).changed();
                if bit % 2 == 1 {
                    ui.end_row();
                }
            }
            ui.end_row();
        });
    if changed {
        spec.key_usage = KEY_USAGES
            .iter()
            .zip(&set)
            .filter(|(_, on)| **on)
            .map(|(b, _)| *b)
            .collect();
    }
    changed |= ui
        .checkbox(&mut spec.key_usage_critical, "Critical")
        .changed();
    changed
}

fn extended_key_usage(ui: &mut Ui, spec: &mut ExtensionSpec, text: &mut ExtText) -> bool {
    let mut changed = false;
    section(ui, "Extended key usage");
    egui::Grid::new("eku_grid")
        .num_columns(2)
        .spacing(vec2(16.0, 4.0))
        .show(ui, |ui| {
            for (i, (name, label)) in NAMED_EKUS.iter().enumerate() {
                let mut on = spec.extended_key_usage.iter().any(|e| e.trim() == *name);
                if ui.checkbox(&mut on, *label).changed() {
                    changed = true;
                    if on {
                        spec.extended_key_usage.push((*name).to_string());
                    } else {
                        spec.extended_key_usage.retain(|e| e.trim() != *name);
                    }
                }
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
        });
    let label = ui.label("Other OIDs");
    changed |= ui
        .add(
            TextEdit::multiline(&mut text.other_eku)
                .desired_rows(1)
                .desired_width(f32::INFINITY)
                .hint_text("One per line, such as 1.3.6.1.5.5.7.3.17"),
        )
        .labelled_by(label.id)
        .changed();
    changed |= ui
        .checkbox(&mut spec.extended_key_usage_critical, "Critical")
        .changed();
    changed
}

/// Every extension a certificate or request can ask for.
pub fn extensions_editor(ui: &mut Ui, spec: &mut ExtensionSpec, text: &mut ExtText) -> bool {
    let mut changed = basic_constraints(ui, spec, text);
    changed |= key_usage(ui, spec);
    changed |= extended_key_usage(ui, spec, text);
    changed |= lines_field(
        ui,
        "Subject alternative names",
        &mut text.san,
        "DNS:www.example.com\nIP:192.0.2.1\nemail:…\nURI:…",
    );
    let weak = ui.visuals().weak_text_color();
    ui.label(
        RichText::new("DNS:copycn copies the common name.")
            .small()
            .color(weak),
    );
    section(ui, "Key identifiers");
    ui.horizontal(|ui| {
        changed |= ui
            .checkbox(&mut spec.subject_key_id, "Subject key identifier")
            .changed();
        changed |= ui
            .checkbox(&mut spec.authority_key_id, "Authority key identifier")
            .changed();
    });
    let uri_hint = "One URI per line, such as http://example.test/ca.crl";
    changed |= lines_field(ui, "CRL distribution points", &mut text.crldp, uri_hint);
    changed |= lines_field(
        ui,
        "OCSP responders",
        &mut text.ocsp,
        "One URI per line, such as http://ocsp.example.test",
    );
    changed |= lines_field(
        ui,
        "CA issuers",
        &mut text.ca_issuers,
        "One URI per line, such as http://example.test/ca.crt",
    );
    changed |= lines_field(
        ui,
        "Certificate policies",
        &mut text.policies,
        "OID [CPS URI], one per line",
    );
    section(ui, "Name constraints");
    let hint = "DNS:example.com\nIP:10.0.0.0/8";
    let label = ui.label("Permitted");
    changed |= ui
        .add(
            TextEdit::multiline(&mut text.permitted)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text(hint),
        )
        .labelled_by(label.id)
        .changed();
    let label = ui.label("Excluded");
    changed |= ui
        .add(
            TextEdit::multiline(&mut text.excluded)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text(hint),
        )
        .labelled_by(label.id)
        .changed();
    changed |= ui
        .checkbox(&mut spec.name_constraints_critical, "Critical")
        .changed();
    changed
}

fn unit_label(unit: ValidityUnit) -> &'static str {
    match unit {
        ValidityUnit::Days => "days",
        ValidityUnit::Months => "months",
        ValidityUnit::Years => "years",
    }
}

/// The validity: an amount and unit, the start date when `start_text` is given (`YYYY-MM-DD`), and the
/// midnight and no-expiry check boxes.
pub fn validity_editor(ui: &mut Ui, v: &mut ValiditySpec, start_text: Option<&mut String>) -> bool {
    let mut changed = false;
    let label = field_label(ui, "Validity");
    ui.horizontal(|ui| {
        ui.add_enabled_ui(!v.no_expiry, |ui| {
            changed |= ui
                .add_sized(
                    vec2(70.0, ui.spacing().interact_size.y),
                    DragValue::new(&mut v.amount).range(1..=u32::MAX),
                )
                .labelled_by(label.id)
                .changed();
            let combo = ComboBox::from_id_salt("validity_unit")
                .width(90.0)
                .selected_text(unit_label(v.unit))
                .show_ui(ui, |ui| {
                    for unit in [
                        ValidityUnit::Days,
                        ValidityUnit::Months,
                        ValidityUnit::Years,
                    ] {
                        changed |= ui
                            .selectable_value(&mut v.unit, unit, unit_label(unit))
                            .changed();
                    }
                });
            combo.response.accessible_name("Validity unit");
        });
        if let Some(start) = start_text {
            let from = ui.label("from");
            changed |= ui
                .add(
                    // Wide enough for a date and a time ("2026-06-01 00:00", as Renew fills it in).
                    TextEdit::singleline(start)
                        .desired_width(140.0)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("YYYY-MM-DD"),
                )
                .labelled_by(from.id)
                .changed();
        }
    });
    changed |= ui
        .checkbox(&mut v.midnight, "Start and end at midnight UTC")
        .changed();
    changed |= ui
        .checkbox(&mut v.no_expiry, "No well-defined expiry")
        .changed();
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use pki_core::spec::template::builtin_templates;

    #[test]
    fn ext_text_round_trips_every_builtin() {
        for t in builtin_templates() {
            let mut spec = t.extensions.clone();
            ExtText::from_spec(&spec).apply_to(&mut spec).unwrap();
            assert_eq!(spec, t.extensions, "{}", t.name);
        }
    }

    #[test]
    fn apply_to_writes_every_field() {
        let text = ExtText {
            san: "DNS:a.example.test\n\n  IP:192.0.2.1 \nDNS:copycn".into(),
            other_eku: "1.2.3.4\nclientAuth".into(),
            crldp: "http://example.test/ca.crl".into(),
            ocsp: "http://ocsp.example.test".into(),
            ca_issuers: "http://example.test/ca.crt".into(),
            policies: "2.5.29.32.0\n1.2.3 http://example.test/cps".into(),
            permitted: "DNS:example.test\nIP:10.0.0.0/8".into(),
            excluded: "DNS:bad.example.test".into(),
            path_len: "1".into(),
        };
        let mut spec = ExtensionSpec {
            basic_constraints: BasicConstraintsSpec::Ca { path_len: None },
            extended_key_usage: vec!["serverAuth".into(), "9.9".into()],
            ..Default::default()
        };
        text.apply_to(&mut spec).unwrap();
        assert_eq!(
            spec.basic_constraints,
            BasicConstraintsSpec::Ca { path_len: Some(1) }
        );
        assert_eq!(
            spec.extended_key_usage,
            ["serverAuth", "1.2.3.4", "clientAuth"]
        );
        assert_eq!(
            spec.subject_alt_names,
            ["DNS:a.example.test", "IP:192.0.2.1", "DNS:copycn"]
        );
        assert_eq!(spec.crl_distribution_points, ["http://example.test/ca.crl"]);
        assert_eq!(spec.ocsp, ["http://ocsp.example.test"]);
        assert_eq!(spec.ca_issuers, ["http://example.test/ca.crt"]);
        assert_eq!(
            spec.policies,
            [
                PolicySpec {
                    oid: "2.5.29.32.0".into(),
                    cps: None
                },
                PolicySpec {
                    oid: "1.2.3".into(),
                    cps: Some("http://example.test/cps".into())
                }
            ]
        );
        assert_eq!(
            spec.permitted_subtrees,
            ["DNS:example.test", "IP:10.0.0.0/8"]
        );
        assert_eq!(spec.excluded_subtrees, ["DNS:bad.example.test"]);
        assert_eq!(
            ExtText::from_spec(&spec).san,
            "DNS:a.example.test\nIP:192.0.2.1\nDNS:copycn"
        );
    }

    #[test]
    fn apply_to_explains_bad_lines_and_changes_nothing() {
        let original = builtin_templates().remove(1).extensions;
        let msg = |text: ExtText| {
            let mut spec = original.clone();
            let e = text.apply_to(&mut spec).unwrap_err().to_string();
            assert_eq!(spec, original, "nothing written on an error");
            e
        };
        let base = ExtText::from_spec(&original);
        assert_eq!(
            msg(ExtText {
                san: "DNX:a".into(),
                ..base.clone()
            }),
            "Subject alternative names: \"DNX:a\" isn't a name. Start it with DNS:, IP:, email:, \
             URI: or RID:."
        );
        assert_eq!(
            msg(ExtText {
                permitted: "IP:10.0.0.0".into(),
                ..base.clone()
            }),
            "Name constraints: \"IP:10.0.0.0\" needs a mask, such as IP:192.0.2.0/24."
        );
        assert!(
            msg(ExtText {
                crldp: "not a uri".into(),
                ..base.clone()
            })
            .starts_with("CRL distribution points: \"not a uri\" isn't a URI.")
        );
        assert_eq!(
            msg(ExtText {
                other_eku: "fooAuth".into(),
                ..base.clone()
            }),
            "Extended key usage: \"fooAuth\" isn't a key purpose Rusty ASN.1 knows. Use a dotted \
             OID instead."
        );
        assert_eq!(
            msg(ExtText {
                policies: "anyPolicy".into(),
                ..base.clone()
            }),
            "Certificate policies: \"anyPolicy\" isn't a dotted OID, such as 2.5.29.32.0."
        );
        let mut ca = builtin_templates().remove(0).extensions;
        let e = ExtText {
            path_len: "-1".into(),
            ..ExtText::from_spec(&ca)
        }
        .apply_to(&mut ca)
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "Basic constraints: The path length is a whole number from 0 to 255, or empty for no \
             limit."
        );
    }

    #[test]
    fn dotted_oids() {
        assert!(is_dotted_oid("1.3.6.1.5.5.7.3.1"));
        assert!(is_dotted_oid("2.5"));
        assert!(!is_dotted_oid("3.1"));
        assert!(!is_dotted_oid("1"));
        assert!(!is_dotted_oid("1..2"));
        assert!(!is_dotted_oid("1.2a"));
    }
}
