//! Validity periods and reusable templates.

use super::{
    SpecError,
    extensions::{BasicConstraintsSpec, ExtensionSpec, KeyUsageBit},
    subject::SubjectRow,
};
use crate::time::no_well_defined_expiry;
use chrono::{DateTime, Datelike, Duration, Months, NaiveTime, Timelike, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum ValidityUnit {
    #[default]
    Days,
    Months,
    Years,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ValiditySpec {
    pub amount: u32,
    pub unit: ValidityUnit,
    /// Start at 00:00:00 and end at 23:59:59 on the last day (XCA's "midnight").
    pub midnight: bool,
    /// notAfter is 9999-12-31 23:59:59 (RFC 5280: no well-defined expiry).
    pub no_expiry: bool,
}

impl Default for ValiditySpec {
    fn default() -> Self {
        ValiditySpec {
            amount: 365,
            unit: ValidityUnit::Days,
            midnight: false,
            no_expiry: false,
        }
    }
}

pub const TEMPLATE_FORMAT: &str = "rusty-asn1-template/1";

/// The largest template file read.
const MAX_TEMPLATE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Template {
    pub format: String,
    pub name: String,
    pub comment: String,
    pub subject: Vec<SubjectRow>,
    pub extensions: ExtensionSpec,
    pub validity: ValiditySpec,
}

/// What the create dialogs edit: a template's content without its identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Draft {
    pub subject: Vec<SubjectRow>,
    pub extensions: ExtensionSpec,
    pub validity: ValiditySpec,
}

const VALIDITY: &str = "Validity";

impl ValiditySpec {
    /// notBefore and notAfter for a certificate starting at `start`, in whole
    /// seconds, with XCA's semantics for `midnight`.
    pub fn range(&self, start: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), SpecError> {
        let start = start
            .with_nanosecond(0)
            .expect("zero is a valid nanosecond");
        let not_before = if self.midnight {
            start.date_naive().and_time(NaiveTime::MIN).and_utc()
        } else {
            start
        };
        if self.no_expiry {
            return Ok((not_before, no_well_defined_expiry()));
        }
        if self.amount == 0 {
            return Err(SpecError::new(
                VALIDITY,
                "The validity must be at least 1 day.",
            ));
        }
        let too_long = || {
            SpecError::new(
                VALIDITY,
                "The validity ends after the year 9999. Choose a shorter period.",
            )
        };
        let end = match self.unit {
            ValidityUnit::Days => start.checked_add_signed(Duration::days(i64::from(self.amount))),
            ValidityUnit::Months => start.checked_add_months(Months::new(self.amount)),
            ValidityUnit::Years => self
                .amount
                .checked_mul(12)
                .and_then(|m| start.checked_add_months(Months::new(m))),
        }
        .filter(|e| e.year() <= 9999)
        .ok_or_else(too_long)?;
        let not_after = if self.midnight {
            let last_day = end.date_naive().pred_opt().ok_or_else(too_long)?;
            last_day
                .and_hms_opt(23, 59, 59)
                .expect("a valid time")
                .and_utc()
        } else {
            end
        };
        Ok((not_before, not_after))
    }
}

fn builtin(
    name: &str,
    comment: &str,
    extensions: ExtensionSpec,
    days: u32,
    years: u32,
) -> Template {
    let validity = if years > 0 {
        ValiditySpec {
            amount: years,
            unit: ValidityUnit::Years,
            ..Default::default()
        }
    } else {
        ValiditySpec {
            amount: days,
            ..Default::default()
        }
    };
    Template {
        format: TEMPLATE_FORMAT.to_string(),
        name: name.to_string(),
        comment: comment.to_string(),
        subject: Vec::new(),
        extensions,
        validity,
    }
}

/// Adapted from XCA's `CA`, `TLS_server` and `TLS_client` templates.
pub fn builtin_templates() -> Vec<Template> {
    use KeyUsageBit::*;
    vec![
        builtin(
            "CA",
            "A certificate authority that can sign certificates, valid for 10 years.",
            ExtensionSpec {
                basic_constraints: BasicConstraintsSpec::Ca { path_len: None },
                basic_constraints_critical: true,
                key_usage: vec![KeyCertSign, CrlSign],
                key_usage_critical: true,
                subject_key_id: true,
                authority_key_id: true,
                ..Default::default()
            },
            0,
            10,
        ),
        builtin(
            "TLS server",
            "A web server certificate for the common name, valid for 365 days.",
            ExtensionSpec {
                basic_constraints: BasicConstraintsSpec::NotCa,
                basic_constraints_critical: true,
                key_usage: vec![
                    DigitalSignature,
                    NonRepudiation,
                    KeyEncipherment,
                    KeyAgreement,
                ],
                extended_key_usage: vec!["serverAuth".to_string()],
                subject_alt_names: vec!["DNS:copycn".to_string()],
                subject_key_id: true,
                authority_key_id: true,
                ..Default::default()
            },
            365,
            0,
        ),
        builtin(
            "TLS client",
            "A client authentication certificate, valid for 365 days.",
            ExtensionSpec {
                basic_constraints: BasicConstraintsSpec::NotCa,
                basic_constraints_critical: true,
                key_usage: vec![
                    DigitalSignature,
                    KeyEncipherment,
                    DataEncipherment,
                    KeyAgreement,
                ],
                extended_key_usage: vec!["clientAuth".to_string()],
                subject_key_id: true,
                authority_key_id: true,
                ..Default::default()
            },
            365,
            0,
        ),
    ]
}

/// Replaces the subject rows, unless the template has none.
pub fn apply_subject(draft: &mut Draft, t: &Template) {
    if !t.subject.is_empty() {
        draft.subject = t.subject.clone();
    }
}

/// Replaces the extensions and the validity.
pub fn apply_extensions(draft: &mut Draft, t: &Template) {
    draft.extensions = t.extensions.clone();
    draft.validity = t.validity.clone();
}

pub fn apply_all(draft: &mut Draft, t: &Template) {
    apply_subject(draft, t);
    apply_extensions(draft, t);
}

impl Template {
    pub fn from_json(bytes: &[u8]) -> Result<Template, SpecError> {
        const FIELD: &str = "Template";
        if bytes.len() > MAX_TEMPLATE_BYTES {
            return Err(SpecError::new(
                FIELD,
                "This file is larger than 1 MiB, too large for a template.",
            ));
        }
        let t: Template = serde_json::from_slice(bytes)
            // serde quotes unknown names from the file as they are.
            .map_err(|e| {
                SpecError::new(
                    FIELD,
                    format!(
                        "This template can't be read: {}.",
                        crate::escape_text(&e.to_string())
                    ),
                )
            })?;
        if t.format != TEMPLATE_FORMAT {
            return Err(SpecError::new(FIELD, "This isn't a Rusty ASN.1 template."));
        }
        if t.name.trim().is_empty() {
            return Err(SpecError::new(FIELD, "This template has no name."));
        }
        Ok(t)
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("a template always serialises")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// The parser's quote of the file is escaped exactly once.
    #[test]
    fn read_errors_escape_file_text_once() {
        let json = "{\"format\": \"rusty-asn1-template/1\", \"name\": \"t\", \
                    \"validity\": {\"unit\": \"x\\\\\u{202e}y\"}}";
        let e = Template::from_json(json.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(e.contains(r"unknown variant `x\\\E2\80\AEy`"), "{e}");
        assert!(!e.contains('\u{202e}'), "{e}");
    }

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    fn start() -> DateTime<Utc> {
        at(2026, 1, 31, 10, 20, 30) + Duration::milliseconds(500)
    }

    fn spec(amount: u32, unit: ValidityUnit) -> ValiditySpec {
        ValiditySpec {
            amount,
            unit,
            ..Default::default()
        }
    }

    #[test]
    fn validity_ranges() {
        let (nb, na) = spec(1, ValidityUnit::Months).range(start()).unwrap();
        assert_eq!(nb, at(2026, 1, 31, 10, 20, 30));
        assert_eq!(na, at(2026, 2, 28, 10, 20, 30));

        let midnight = ValiditySpec {
            midnight: true,
            ..spec(1, ValidityUnit::Years)
        };
        let (nb, na) = midnight.range(start()).unwrap();
        assert_eq!(nb, at(2026, 1, 31, 0, 0, 0));
        assert_eq!(na, at(2027, 1, 30, 23, 59, 59));

        let forever = ValiditySpec {
            no_expiry: true,
            ..spec(0, ValidityUnit::Days)
        };
        assert_eq!(
            forever.range(start()).unwrap().1,
            at(9999, 12, 31, 23, 59, 59)
        );

        let (_, na) = spec(10, ValidityUnit::Days).range(start()).unwrap();
        assert_eq!(na, at(2026, 2, 10, 10, 20, 30));

        assert_eq!(
            spec(0, ValidityUnit::Days)
                .range(start())
                .unwrap_err()
                .to_string(),
            "Validity: The validity must be at least 1 day."
        );
        let too_long = "Validity: The validity ends after the year 9999. Choose a shorter period.";
        for unit in [
            ValidityUnit::Years,
            ValidityUnit::Months,
            ValidityUnit::Days,
        ] {
            assert_eq!(
                spec(u32::MAX, unit).range(start()).unwrap_err().to_string(),
                too_long
            );
        }
        assert_eq!(
            spec(8000, ValidityUnit::Years)
                .range(start())
                .unwrap_err()
                .to_string(),
            too_long
        );
    }

    #[test]
    fn builtin_templates_match_the_brief() {
        let all = builtin_templates();
        let names: Vec<_> = all.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["CA", "TLS server", "TLS client"]);
        assert!(
            all.iter()
                .all(|t| t.format == TEMPLATE_FORMAT && t.subject.is_empty())
        );
        assert_eq!(all[0].validity, spec(10, ValidityUnit::Years));
        assert_eq!(all[1].validity, spec(365, ValidityUnit::Days));
        assert_eq!(all[2].extensions.extended_key_usage, ["clientAuth"]);
        assert!(all[2].extensions.subject_alt_names.is_empty());
    }

    #[test]
    fn apply_semantics() {
        let mut draft = Draft {
            subject: vec![SubjectRow::new("CN", "x")],
            ..Default::default()
        };
        let server = builtin_templates().remove(1);
        apply_subject(&mut draft, &server);
        assert_eq!(draft.subject, [SubjectRow::new("CN", "x")]);
        apply_extensions(&mut draft, &server);
        assert_eq!(draft.extensions.extended_key_usage, ["serverAuth"]);
        assert_eq!(draft.validity, spec(365, ValidityUnit::Days));
        assert_eq!(draft.subject, [SubjectRow::new("CN", "x")]);

        let user = Template {
            format: TEMPLATE_FORMAT.into(),
            name: "Acme".into(),
            subject: vec![SubjectRow::new("O", "Acme")],
            ..Default::default()
        };
        apply_all(&mut draft, &user);
        assert_eq!(draft.subject, [SubjectRow::new("O", "Acme")]);
        assert_eq!(draft.extensions, ExtensionSpec::default());
    }

    #[test]
    fn template_json_round_trip() {
        for t in builtin_templates() {
            assert_eq!(Template::from_json(&t.to_json()).unwrap(), t);
        }
        let ca = &builtin_templates()[0];
        assert!(
            String::from_utf8(ca.to_json())
                .unwrap()
                .contains("keyCertSign")
        );
        let err = |json: &str| {
            Template::from_json(json.as_bytes())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            err(r#"{"name":"x"}"#),
            "Template: This isn't a Rusty ASN.1 template."
        );
        assert_eq!(
            err(r#"{"format":"rusty-asn1-template/1","name":" "}"#),
            "Template: This template has no name."
        );
        assert!(err("not json").starts_with("Template: This template can't be read"));
        let big = vec![b' '; MAX_TEMPLATE_BYTES + 1];
        assert!(
            Template::from_json(&big)
                .unwrap_err()
                .message
                .contains("larger than 1 MiB")
        );
    }
}
