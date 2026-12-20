//! Subject rows: the editable form of a distinguished name.

use super::SpecError;
use crate::{der_write, name::Name, oids};
use const_oid::ObjectIdentifier;

/// One subject field. `attr` is a short name from [`SUBJECT_ATTRIBUTES`] or a
/// dotted OID.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct SubjectRow {
    pub attr: String,
    pub value: String,
}

impl SubjectRow {
    pub fn new(attr: &str, value: &str) -> SubjectRow {
        SubjectRow {
            attr: attr.to_string(),
            value: value.to_string(),
        }
    }
}

/// (short name, label, OID, most characters), in the order the editor offers them.
pub const SUBJECT_ATTRIBUTES: [(&str, &str, ObjectIdentifier, usize); 14] = [
    ("CN", "Common name", oids::AT_COMMON_NAME, 64),
    ("O", "Organisation", oids::AT_ORGANIZATION, 64),
    ("OU", "Organisational unit", oids::AT_ORG_UNIT, 64),
    ("C", "Country", oids::AT_COUNTRY, 2),
    ("ST", "State or province", oids::AT_STATE, 128),
    ("L", "Locality", oids::AT_LOCALITY, 128),
    ("street", "Street address", oids::AT_STREET, 128),
    ("emailAddress", "Email address", oids::AT_EMAIL_ADDRESS, 255),
    ("serialNumber", "Serial number", oids::AT_SERIAL_NUMBER, 64),
    ("DC", "Domain component", oids::AT_DOMAIN_COMPONENT, 63),
    ("title", "Title", oids::AT_TITLE, 64),
    ("GN", "Given name", oids::AT_GIVEN_NAME, 64),
    ("SN", "Surname", oids::AT_SURNAME, 64),
    ("UID", "User ID", oids::AT_USER_ID, 256),
];

/// Where a subject comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectInput {
    Rows(Vec<SubjectRow>),
    /// Kept byte for byte (from a request or a renewed certificate).
    Der(Vec<u8>),
}

const FIELD: &str = "Subject";

fn err(message: impl Into<String>) -> SpecError {
    SpecError::new(FIELD, message)
}

fn lookup(attr: &str) -> Option<&'static (&'static str, &'static str, ObjectIdentifier, usize)> {
    SUBJECT_ATTRIBUTES
        .iter()
        .find(|(short, ..)| short.eq_ignore_ascii_case(attr.trim()))
}

fn is_printable(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c))
}

/// One attribute's `AttributeTypeAndValue`.
fn encode_row(row: &SubjectRow) -> Result<Vec<u8>, SpecError> {
    let (oid, label, max, short) = match lookup(&row.attr) {
        Some((short, label, oid, max)) => (*oid, (*label).to_string(), Some(*max), *short),
        None => {
            let attr = row.attr.trim();
            let oid = attr
                .contains('.')
                .then(|| ObjectIdentifier::new(attr).ok())
                .flatten()
                .ok_or_else(|| {
                    err(format!(
                        "\"{}\" isn't a subject field Rusty ASN.1 knows. Use a dotted OID instead.",
                        row.attr
                    ))
                })?;
            (oid, attr.to_string(), None, "")
        }
    };
    let value = row.value.as_str();
    if value.trim().is_empty() {
        return Err(err(format!(
            "Enter a value for {label}, or remove the row."
        )));
    }
    if short == "C" && !(value.len() == 2 && value.chars().all(|c| c.is_ascii_alphabetic())) {
        return Err(err("A country (C) is two letters, such as US."));
    }
    if let Some(max) = max
        && value.chars().count() > max
    {
        return Err(err(format!("{label} can be at most {max} characters.")));
    }
    let encoded = match short {
        "C" | "serialNumber" => {
            if !is_printable(value) {
                return Err(err(format!(
                    "{label} can only use letters, digits, spaces and ' ( ) + , - . / : = ?"
                )));
            }
            der_write::printable(value)
        }
        "emailAddress" | "DC" => {
            if !value.is_ascii() {
                return Err(err(format!("{label} can only use ASCII characters.")));
            }
            der_write::ia5(value)
        }
        _ => der_write::utf8(value),
    };
    Ok(der_write::seq(&[&der_write::oid(&oid), &encoded]))
}

/// The Name DER for rows in display order: one single-attribute RDN per row,
/// written in reverse so the last row is the first RDN.
pub fn encode_subject(rows: &[SubjectRow]) -> Result<Vec<u8>, SpecError> {
    if rows.is_empty() {
        return Err(err(
            "Add at least one subject field, such as a common name (CN).",
        ));
    }
    let rdns = rows
        .iter()
        .rev()
        .map(|row| Ok(der_write::set_of(&[&encode_row(row)?])))
        .collect::<Result<Vec<_>, SpecError>>()?;
    let parts: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    Ok(der_write::seq(&parts))
}

pub fn subject_der(input: &SubjectInput) -> Result<Vec<u8>, SpecError> {
    match input {
        SubjectInput::Rows(rows) => encode_subject(rows),
        SubjectInput::Der(der) => Ok(der.clone()),
    }
}

/// The rows of a name in display order, or `None` when the name can't be
/// edited as rows: an RDN with several attributes, an attribute outside the
/// table, or a value that doesn't decode.
pub fn rows_from_name(name: &Name) -> Option<Vec<SubjectRow>> {
    name.rdns
        .iter()
        .rev()
        .map(|rdn| {
            let [atv] = rdn.0.as_slice() else {
                return None;
            };
            let (short, ..) = SUBJECT_ATTRIBUTES
                .iter()
                .find(|(_, _, o, _)| *o == atv.oid)?;
            Some(SubjectRow::new(short, &atv.text()?))
        })
        .collect()
}

pub fn common_name(input: &SubjectInput) -> Option<String> {
    match input {
        SubjectInput::Rows(rows) => rows
            .iter()
            .find(|r| r.attr.trim().eq_ignore_ascii_case("CN"))
            .map(|r| r.value.clone()),
        SubjectInput::Der(der) => Name::from_der(der).ok()?.common_name(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cert::Certificate, test_util::fixture};

    fn leaf() -> Certificate {
        Certificate::from_der(&fixture("leaf.pem")).unwrap()
    }

    fn leaf_rows() -> Vec<SubjectRow> {
        vec![
            SubjectRow::new("CN", "api.example.test"),
            SubjectRow::new("O", "Rusty ASN.1 Tests"),
            SubjectRow::new("C", "US"),
        ]
    }

    #[test]
    fn subject_matches_openssl_encoding() {
        let leaf = leaf();
        assert_eq!(encode_subject(&leaf_rows()).unwrap(), leaf.subject.der);
        assert_eq!(rows_from_name(&leaf.subject), Some(leaf_rows()));
    }

    #[test]
    fn subject_errors_are_explained() {
        let msg = |rows: &[SubjectRow]| encode_subject(rows).unwrap_err().to_string();
        assert_eq!(
            msg(&[SubjectRow::new("C", "USA")]),
            "Subject: A country (C) is two letters, such as US."
        );
        assert_eq!(
            msg(&[]),
            "Subject: Add at least one subject field, such as a common name (CN)."
        );
        assert_eq!(
            msg(&[SubjectRow::new("CN", &"a".repeat(65))]),
            "Subject: Common name can be at most 64 characters."
        );
        assert_eq!(
            msg(&[SubjectRow::new("emailAddress", "é@x")]),
            "Subject: Email address can only use ASCII characters."
        );
        assert_eq!(
            msg(&[SubjectRow::new("CN", "")]),
            "Subject: Enter a value for Common name, or remove the row."
        );
        assert_eq!(
            msg(&[SubjectRow::new("serialNumber", "a*b")]),
            "Subject: Serial number can only use letters, digits, spaces and ' ( ) + , - . / : = ?"
        );
        assert_eq!(
            msg(&[SubjectRow::new("nope", "x")]),
            "Subject: \"nope\" isn't a subject field Rusty ASN.1 knows. Use a dotted OID instead."
        );
    }

    #[test]
    fn dotted_oid_rows_use_utf8() {
        let der = encode_subject(&[SubjectRow::new("1.2.3.4", "é")]).unwrap();
        let name = Name::from_der(&der).unwrap();
        assert_eq!(name.rdns[0].0[0].tag, 0x0C);
        assert_eq!(
            rows_from_name(&name),
            None,
            "an unlisted attribute isn't editable as rows"
        );
    }

    #[test]
    fn multi_valued_rdn_is_not_editable() {
        let atv = |s: &str| {
            der_write::seq(&[&der_write::oid(&oids::AT_COMMON_NAME), &der_write::utf8(s)])
        };
        let der = der_write::seq(&[&der_write::set_of(&[&atv("a"), &atv("b")])]);
        assert_eq!(rows_from_name(&Name::from_der(&der).unwrap()), None);
    }

    #[test]
    fn common_name_from_rows_and_der() {
        let leaf = leaf();
        assert_eq!(
            common_name(&SubjectInput::Rows(leaf_rows())).as_deref(),
            Some("api.example.test")
        );
        assert_eq!(
            common_name(&SubjectInput::Der(leaf.subject.der.clone())).as_deref(),
            Some("api.example.test")
        );
        assert_eq!(common_name(&SubjectInput::Rows(vec![])), None);
        assert_eq!(
            subject_der(&SubjectInput::Der(leaf.subject.der.clone())).unwrap(),
            leaf.subject.der
        );
    }
}
