//! X.501 names, with RFC 5280 section 7.1 comparison and a readable display.

use crate::{
    ParseError,
    der_util::{self, DerReader, Tlv},
    oids,
};
use const_oid::ObjectIdentifier;

/// The most attributes one relative distinguished name may hold. Real names
/// have one or two; the cap bounds comparison and display work.
pub const MAX_RDN_ATTRIBUTES: usize = 64;

/// The most relative distinguished names one name may hold. Real names have
/// a handful; the cap bounds comparison and display work.
pub const MAX_NAME_RDNS: usize = 128;

fn err(detail: &str) -> ParseError {
    ParseError {
        what: "name",
        detail: detail.to_string(),
    }
}

/// One attribute type and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atv {
    pub oid: ObjectIdentifier,
    pub tag: u8,
    pub value: Vec<u8>,
}

const TEXT_TAGS: [u8; 6] = [12, 19, 20, 22, 28, 30];

impl Atv {
    /// The value as text, when its string type is a known one and it decodes.
    pub fn text(&self) -> Option<String> {
        let v = &self.value;
        match self.tag {
            12 => String::from_utf8(v.clone()).ok(),
            19 | 22 => v
                .is_ascii()
                .then(|| String::from_utf8_lossy(v).into_owned()),
            20 => Some(v.iter().map(|&b| char::from(b)).collect()),
            30 => {
                if !v.len().is_multiple_of(2) {
                    return None;
                }
                let units = v.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c));
                char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .ok()
            }
            28 => {
                if !v.len().is_multiple_of(4) {
                    return None;
                }
                v.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| char::from_u32(u32::from_be_bytes(*c)))
                    .collect()
            }
            _ => None,
        }
    }

    fn normalised(&self) -> Option<String> {
        if !TEXT_TAGS.contains(&self.tag) {
            return None;
        }
        let t = self.text()?;
        Some(
            t.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        )
    }

    fn matches(&self, other: &Atv) -> bool {
        if self.oid != other.oid {
            return false;
        }
        if let (Some(a), Some(b)) = (self.normalised(), other.normalised()) {
            return a == b;
        }
        self.tag == other.tag && self.value == other.value
    }

    /// `type=value`, the value RFC 4514-escaped, or as read when `raw`.
    fn display(&self, raw: bool) -> String {
        let value = match self.text() {
            Some(t) if raw => t,
            Some(t) => escape_value(&t),
            None => format!("#{}", hex::encode(&self.value)),
        };
        format!("{}={}", short_name(&self.oid), value)
    }
}

/// Characters displayed unescaped: ASCII graphic, space, and non-ASCII
/// alphanumerics. The Hangul filler letters count as alphabetic but are blank, so
/// they are excluded.
fn shown_as_is(c: char) -> bool {
    c.is_ascii_graphic()
        || c == ' '
        || (!c.is_ascii()
            && c.is_alphanumeric()
            && !matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'))
}

fn push_hex_escaped(out: &mut String, c: char) {
    let mut buf = [0u8; 4];
    for b in c.encode_utf8(&mut buf).bytes() {
        out.push_str(&format!("\\{b:02X}"));
    }
}

/// Escapes a value for display per RFC 4514 section 2.4. Only ASCII graphic
/// characters, spaces and non-ASCII alphanumerics are shown as is; every other
/// character becomes `\XX` UTF-8 hex escapes. `=` is left as is.
pub(crate) fn escape_value(s: &str) -> String {
    let n = s.chars().count();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '#' | ' ' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            ' ' if i == n - 1 => out.push_str("\\ "),
            c if !shown_as_is(c) => push_hex_escaped(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// Escapes text taken from a certificate for display as a single item (a
/// comment, a notice, a common name). It uses the same allowlist as
/// `escape_value`, so control characters, bidirectional overrides and
/// invisible characters never reach the screen, but it leaves list separators
/// such as commas alone. Backslashes are doubled so that text can't imitate an
/// escape sequence.
pub fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if !shown_as_is(c) => push_hex_escaped(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// Escapes what [`sanitize_text`] escapes except backslashes, for text that
/// was already escaped once (so it isn't escaped twice) but must still never
/// show a control character.
pub(crate) fn sanitize_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' || shown_as_is(c) {
            out.push(c);
        } else {
            push_hex_escaped(&mut out, c);
        }
    }
    out
}

/// An attribute value whose string type is unknown or whose bytes don't decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndecodableValue {
    pub tag: u8,
    pub value: Vec<u8>,
}

/// A hashable form of a name: two keys are equal exactly when the names
/// `matches` (RFC 5280 §7.1). Used to index certificates by name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NameKey(Vec<Vec<AtvKey>>);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct AtvKey {
    oid: Vec<u8>,
    value: AtvValueKey,
}

/// `Atv::matches` compares normalised text when both values decode, and the
/// raw tag and bytes otherwise. A decodable value never equals an undecodable
/// one byte for byte, so the two kinds of key never need to meet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AtvValueKey {
    Text(String),
    Raw(u8, Vec<u8>),
}

impl Atv {
    fn match_key(&self) -> AtvKey {
        AtvKey {
            oid: self.oid.as_bytes().to_vec(),
            value: match self.normalised() {
                Some(t) => AtvValueKey::Text(t),
                None => AtvValueKey::Raw(self.tag, self.value.clone()),
            },
        }
    }
}

/// A relative distinguished name: one or more attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn(pub Vec<Atv>);

impl Rdn {
    /// The attributes' match keys, sorted: two RDNs match exactly when these
    /// are equal, since attributes within an RDN are unordered.
    fn sorted_keys(&self) -> Vec<AtvKey> {
        let mut keys: Vec<AtvKey> = self.0.iter().map(Atv::match_key).collect();
        keys.sort();
        keys
    }

    /// O(k log k) in the number of attributes, which the parser caps at
    /// [`MAX_RDN_ATTRIBUTES`].
    fn matches(&self, other: &Rdn) -> bool {
        match (self.0.as_slice(), other.0.as_slice()) {
            ([a], [b]) => a.matches(b),
            (a, b) if a.len() == b.len() => self.sorted_keys() == other.sorted_keys(),
            _ => false,
        }
    }
}

/// A distinguished name. `PartialEq` is byte equality; use `matches` for RFC comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub rdns: Vec<Rdn>,
    pub der: Vec<u8>,
}

fn short_name(oid: &ObjectIdentifier) -> String {
    let table: [(&ObjectIdentifier, &str); 14] = [
        (&oids::AT_COMMON_NAME, "CN"),
        (&oids::AT_SERIAL_NUMBER, "SERIALNUMBER"),
        (&oids::AT_COUNTRY, "C"),
        (&oids::AT_LOCALITY, "L"),
        (&oids::AT_STATE, "ST"),
        (&oids::AT_STREET, "STREET"),
        (&oids::AT_ORGANIZATION, "O"),
        (&oids::AT_ORG_UNIT, "OU"),
        (&oids::AT_TITLE, "title"),
        (&oids::AT_GIVEN_NAME, "GN"),
        (&oids::AT_SURNAME, "SN"),
        (&oids::AT_DOMAIN_COMPONENT, "DC"),
        (&oids::AT_USER_ID, "UID"),
        (&oids::AT_EMAIL_ADDRESS, "emailAddress"),
    ];
    table
        .iter()
        .find(|(o, _)| *o == oid)
        .map_or_else(|| oid.to_string(), |(_, n)| (*n).to_string())
}

impl Name {
    pub fn from_der(der: &[u8]) -> Result<Name, ParseError> {
        let mut r = DerReader::new(der);
        let tlv = r.read_tag(0x30)?;
        r.expect_end()?;
        Name::from_tlv(&tlv)
    }

    pub fn from_tlv(tlv: &Tlv) -> Result<Name, ParseError> {
        if tlv.tag != 0x30 {
            return Err(err("a SEQUENCE was expected"));
        }
        let mut rdns = Vec::new();
        let mut seq = DerReader::sub(tlv);
        while !seq.is_empty() {
            if rdns.len() == MAX_NAME_RDNS {
                return Err(err(&format!(
                    "it has more than {MAX_NAME_RDNS} relative names"
                )));
            }
            let set = seq.read_tag(0x31)?;
            let mut atvs = Vec::new();
            let mut s = DerReader::sub(&set);
            while !s.is_empty() {
                if atvs.len() == MAX_RDN_ATTRIBUTES {
                    return Err(err(&format!(
                        "a relative name has more than {MAX_RDN_ATTRIBUTES} attributes"
                    )));
                }
                let atv = s.read_tag(0x30)?;
                let mut a = DerReader::sub(&atv);
                let oid = der_util::oid(&a.read()?)?;
                let value = a.read()?;
                a.expect_end()?;
                atvs.push(Atv {
                    oid,
                    tag: value.tag,
                    value: value.value.to_vec(),
                });
            }
            if atvs.is_empty() {
                return Err(err("it has an empty relative name"));
            }
            rdns.push(Rdn(atvs));
        }
        Ok(Name {
            rdns,
            der: tlv.raw.to_vec(),
        })
    }

    /// RFC 5280 section 7.1 comparison.
    pub fn matches(&self, other: &Name) -> bool {
        self.rdns.len() == other.rdns.len() && self.has_prefix(other)
    }

    /// See [`NameKey`]. Attributes within an RDN are unordered, so each RDN's
    /// keys are sorted.
    pub(crate) fn match_key(&self) -> NameKey {
        NameKey(self.rdns.iter().map(Rdn::sorted_keys).collect())
    }

    /// Whether `base`'s RDNs are a prefix of this name's RDNs.
    pub fn is_within(&self, base: &Name) -> bool {
        base.rdns.len() <= self.rdns.len() && self.has_prefix(base)
    }

    fn has_prefix(&self, base: &Name) -> bool {
        base.rdns.iter().zip(&self.rdns).all(|(b, s)| s.matches(b))
    }

    pub fn display(&self) -> String {
        self.render(false)
    }

    /// Like `display`, with each value as read (not escaped). For callers
    /// that escape text themselves before showing it.
    pub fn display_raw(&self) -> String {
        self.render(true)
    }

    fn render(&self, raw: bool) -> String {
        if self.rdns.is_empty() {
            return "(empty name)".to_string();
        }
        self.rdns
            .iter()
            .rev()
            .map(|rdn| {
                rdn.0
                    .iter()
                    .map(|atv| atv.display(raw))
                    .collect::<Vec<_>>()
                    .join(" + ")
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn common_name(&self) -> Option<String> {
        self.rdns
            .iter()
            .rev()
            .flat_map(|r| &r.0)
            .find(|a| a.oid == oids::AT_COMMON_NAME)
            .and_then(Atv::text)
    }

    /// Every PKCS#9 emailAddress value, in order. A value that can't be decoded
    /// is returned as `Err`, never dropped: name-constraint checks must treat an
    /// undecodable value as a violation.
    pub fn email_addresses(&self) -> Vec<Result<String, UndecodableValue>> {
        self.rdns
            .iter()
            .flat_map(|r| &r.0)
            .filter(|a| a.oid == oids::AT_EMAIL_ADDRESS)
            .map(|a| {
                a.text().ok_or_else(|| UndecodableValue {
                    tag: a.tag,
                    value: a.value.clone(),
                })
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }
}

#[cfg(test)]
fn tlv_bytes(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Builds a Name's DER from `(dotted OID, string tag, value)` triples, for tests.
#[cfg(test)]
pub(crate) fn encode_for_test(rdns: &[&[(&str, u8, &str)]]) -> Vec<u8> {
    let mut seq = Vec::new();
    for rdn in rdns {
        let mut set = Vec::new();
        for (dotted, tag, value) in *rdn {
            let oid = ObjectIdentifier::new_unwrap(dotted);
            let bytes: Vec<u8> = match tag {
                30 => value.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                28 => value
                    .chars()
                    .flat_map(|c| (c as u32).to_be_bytes())
                    .collect(),
                20 => value.chars().map(|c| c as u32 as u8).collect(),
                _ => value.as_bytes().to_vec(),
            };
            let mut atv = tlv_bytes(0x06, oid.as_bytes());
            atv.extend(tlv_bytes(*tag, &bytes));
            set.extend(tlv_bytes(0x30, &atv));
        }
        seq.extend(tlv_bytes(0x31, &set));
    }
    tlv_bytes(0x30, &seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CN: &str = "2.5.4.3";
    const O: &str = "2.5.4.10";
    const C: &str = "2.5.4.6";
    const EMAIL: &str = "1.2.840.113549.1.9.1";

    fn n(rdns: &[&[(&str, u8, &str)]]) -> Name {
        Name::from_der(&encode_for_test(rdns)).unwrap()
    }

    #[test]
    fn display_raw_keeps_values_as_read() {
        let name = n(&[&[(O, 12, "Acme, Inc")], &[(CN, 12, "a\\b + c")]]);
        assert_eq!(name.display(), "CN=a\\\\b \\+ c, O=Acme\\, Inc");
        assert_eq!(name.display_raw(), "CN=a\\b + c, O=Acme, Inc");
        // Values that aren't text are shown as hex either way.
        let odd = n(&[&[(O, 0x04, "\u{1}")]]);
        assert_eq!(odd.display_raw(), "O=#01");
        assert_eq!(odd.display_raw(), odd.display());
        assert_eq!(n(&[]).display_raw(), "(empty name)");
    }

    #[test]
    fn display_reverses_rdns() {
        assert_eq!(
            n(&[
                &[(C, 19, "US")],
                &[(O, 12, "Example Corp")],
                &[(CN, 12, "api.example.com")]
            ])
            .display(),
            "CN=api.example.com, O=Example Corp, C=US"
        );
    }

    #[test]
    fn display_multivalued_unknown_and_empty() {
        assert_eq!(
            n(&[&[(CN, 12, "a"), (O, 12, "b")], &[("1.2.3.4", 12, "x")]]).display(),
            "1.2.3.4=x, CN=a + O=b"
        );
        assert_eq!(n(&[]).display(), "(empty name)");
        assert!(n(&[]).is_empty());
        let undecodable = Atv {
            oid: oids::AT_COMMON_NAME,
            tag: 4,
            value: vec![0xab, 0x01],
        };
        assert_eq!(undecodable.display(false), "CN=#ab01");
    }

    #[test]
    fn names_match_ignoring_case_whitespace_and_string_type() {
        let a = n(&[&[(C, 19, "US")], &[(CN, 19, "Good  CA ")]]);
        let b = n(&[&[(C, 19, "us")], &[(CN, 12, "good ca")]]);
        assert!(a.matches(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn rdn_order_matters_but_atv_order_does_not() {
        assert!(
            !n(&[&[(C, 19, "US")], &[(O, 19, "X")]])
                .matches(&n(&[&[(O, 19, "X")], &[(C, 19, "US")]]))
        );
        assert!(
            n(&[&[(C, 19, "US"), (O, 19, "X")]]).matches(&n(&[&[(O, 19, "X"), (C, 19, "US")]]))
        );
    }

    #[test]
    fn rdn_attribute_count_is_capped() {
        let values: Vec<String> = (0..65).map(|i| format!("v{i}")).collect();
        let atvs = |k: usize| -> Vec<(&str, u8, &str)> {
            values[..k].iter().map(|v| (CN, 12, v.as_str())).collect()
        };
        let at_cap = atvs(64);
        assert!(Name::from_der(&encode_for_test(&[&at_cap])).is_ok());
        let over = atvs(65);
        let e = Name::from_der(&encode_for_test(&[&over])).unwrap_err();
        assert_eq!(
            e.to_string(),
            "This name can't be read: a relative name has more than 64 attributes."
        );
    }

    #[test]
    fn rdn_count_is_capped() {
        let values: Vec<String> = (0..129).map(|i| format!("v{i}")).collect();
        let rdns: Vec<Vec<(&str, u8, &str)>> =
            values.iter().map(|v| vec![(CN, 12, v.as_str())]).collect();
        let refs: Vec<&[(&str, u8, &str)]> = rdns.iter().map(Vec::as_slice).collect();
        assert!(Name::from_der(&encode_for_test(&refs[..128])).is_ok());
        let e = Name::from_der(&encode_for_test(&refs)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "This name can't be read: it has more than 128 relative names."
        );
    }

    #[test]
    fn rdn_at_the_cap_matches_in_any_order() {
        let values: Vec<String> = (0..64).map(|i| format!("Value {i}")).collect();
        let forward: Vec<(&str, u8, &str)> = values.iter().map(|v| (CN, 12, v.as_str())).collect();
        let upper: Vec<String> = values.iter().rev().map(|v| v.to_uppercase()).collect();
        let reversed: Vec<(&str, u8, &str)> = upper.iter().map(|v| (CN, 19, v.as_str())).collect();
        let a = n(&[&[(C, 19, "US")], &forward]);
        let b = n(&[&[(C, 19, "US")], &reversed]);
        assert!(a.matches(&b) && b.matches(&a) && a.is_within(&b));
        let mut changed = reversed.clone();
        changed[10] = (CN, 19, "other");
        assert!(!a.matches(&n(&[&[(C, 19, "US")], &changed])));
        // Same values, but one attribute appears twice and another not at all.
        let mut dup = forward.clone();
        dup[1] = dup[0];
        assert!(!a.matches(&n(&[&[(C, 19, "US")], &dup])));
    }

    #[test]
    fn is_within_is_rdn_prefix() {
        let base = n(&[&[(C, 19, "US")], &[(O, 19, "Rusty ASN.1 Tests")]]);
        assert!(
            n(&[
                &[(C, 19, "US")],
                &[(O, 19, "rusty asn.1 tests")],
                &[(CN, 12, "x")]
            ])
            .is_within(&base)
        );
        assert!(!n(&[&[(C, 19, "US")], &[(CN, 12, "x")]]).is_within(&base));
        assert!(n(&[&[(C, 19, "US")]]).is_within(&n(&[])));
    }

    #[test]
    fn bmp_and_universal_strings_decode_and_match() {
        let a = n(&[&[(CN, 30, "Zoë")]]);
        let b = n(&[&[(CN, 28, "ZOË")]]);
        assert_eq!(a.common_name().as_deref(), Some("Zoë"));
        assert!(a.matches(&b));
    }

    #[test]
    fn match_key_is_equal_exactly_when_names_match() {
        let atv = |tag: u8, value: &[u8]| Atv {
            oid: oids::AT_COMMON_NAME,
            tag,
            value: value.to_vec(),
        };
        let raw = |atvs: Vec<Vec<Atv>>| Name {
            rdns: atvs.into_iter().map(Rdn).collect(),
            der: Vec::new(),
        };
        let names = [
            n(&[&[(C, 19, "US")], &[(CN, 19, "Good  CA ")]]),
            n(&[&[(C, 19, "us")], &[(CN, 12, "good ca")]]),
            n(&[&[(C, 19, "US")], &[(CN, 12, "Other CA")]]),
            n(&[&[(CN, 12, "Good CA")], &[(C, 19, "US")]]),
            n(&[&[(C, 19, "US"), (O, 19, "X")]]),
            n(&[&[(O, 19, "x"), (C, 12, "us")]]),
            n(&[&[(C, 19, "US")], &[(O, 19, "X")]]),
            n(&[&[(C, 19, "US")]]),
            n(&[]),
            n(&[&[(CN, 30, "Zoë")]]),
            n(&[&[(CN, 28, "ZOË")]]),
            n(&[&[(EMAIL, 22, "A@B.test")]]),
            n(&[&[(CN, 22, "A@B.test")]]),
            raw(vec![vec![atv(30, &[1])]]),
            raw(vec![vec![atv(30, &[1])]]),
            raw(vec![vec![atv(30, &[2])]]),
            raw(vec![vec![atv(4, &[1])]]),
            raw(vec![vec![atv(12, b"a"), atv(12, b"a")]]),
            raw(vec![vec![atv(12, b"A"), atv(19, b"a")]]),
            raw(vec![vec![atv(12, b"a"), atv(12, b"b")]]),
        ];
        let mut matched = 0;
        for a in &names {
            for b in &names {
                assert_eq!(
                    a.match_key() == b.match_key(),
                    a.matches(b),
                    "{} vs {}",
                    a.display(),
                    b.display()
                );
                matched += usize::from(a.matches(b));
            }
        }
        // Not only the diagonal: several distinct encodings match.
        assert!(matched > names.len() + 6, "{matched}");
    }

    #[test]
    fn undecodable_values_compare_by_bytes() {
        let bad = |v: Vec<u8>| Atv {
            oid: oids::AT_COMMON_NAME,
            tag: 30,
            value: v,
        };
        assert!(bad(vec![1]).text().is_none());
        assert!(bad(vec![1]).matches(&bad(vec![1])));
        assert!(!bad(vec![1]).matches(&bad(vec![2])));
    }

    #[test]
    fn display_escapes_rfc4514_specials() {
        let one = |v: &str| n(&[&[(CN, 12, v)]]).display();
        assert_eq!(one("evil, O=Trusted CA"), "CN=evil\\, O=Trusted CA");
        assert_ne!(
            one("evil, O=Trusted CA"),
            n(&[&[(O, 12, "Trusted CA")], &[(CN, 12, "evil")]]).display()
        );
        for c in ['"', '+', ',', ';', '<', '>', '\\'] {
            assert_eq!(one(&format!("a{c}b")), format!("CN=a\\{c}b"));
        }
        assert_eq!(one(" a b "), "CN=\\ a b\\ ");
        assert_eq!(one("#a#"), "CN=\\#a#");
        assert_eq!(one("a\0b"), "CN=a\\00b");
        assert_eq!(one("a\nb\x7f"), "CN=a\\0Ab\\7F");
        assert_eq!(one("a\u{202e}b"), "CN=a\\E2\\80\\AEb");
        assert_eq!(one("a\u{200b}\u{feff}"), "CN=a\\E2\\80\\8B\\EF\\BB\\BF");
        assert_eq!(one("a\u{85}"), "CN=a\\C2\\85");
        assert_eq!(one("Zoë"), "CN=Zoë");
        assert_eq!(one("a\u{e0041}"), "CN=a\\F3\\A0\\81\\81");
        assert_eq!(one("a\u{fe0f}"), "CN=a\\EF\\B8\\8F");
        assert_eq!(one("a\u{3164}"), "CN=a\\E3\\85\\A4");
        assert_eq!(one("a\u{a0}b"), "CN=a\\C2\\A0b");
        assert_eq!(one("a\u{2003}b"), "CN=a\\E2\\80\\83b");
        for ok in ["Zürich", "東京", "Ελλάδα", "a b"] {
            assert_eq!(one(ok), format!("CN={ok}"));
        }
    }

    #[test]
    fn common_name_and_email() {
        let name = n(&[
            &[("1.2.840.113549.1.9.1", 22, "a@example.com")],
            &[(CN, 12, "x")],
        ]);
        assert_eq!(name.common_name().as_deref(), Some("x"));
        assert_eq!(
            name.email_addresses(),
            vec![Ok("a@example.com".to_string())]
        );
    }

    #[test]
    fn undecodable_email_is_reported_not_dropped() {
        let name = n(&[
            &[(EMAIL, 4, "raw")],
            &[(EMAIL, 22, "a@example.com")],
            &[(EMAIL, 30, "ok@example.com")],
        ]);
        let got = name.email_addresses();
        assert_eq!(got.len(), 3);
        assert_eq!(
            got[0],
            Err(UndecodableValue {
                tag: 4,
                value: b"raw".to_vec()
            })
        );
        assert_eq!(got[1], Ok("a@example.com".to_string()));
        assert_eq!(got[2], Ok("ok@example.com".to_string()));
        let bad = Atv {
            oid: oids::AT_EMAIL_ADDRESS,
            tag: 30,
            value: vec![1],
        };
        assert!(bad.text().is_none());
    }

    #[test]
    fn rejects_malformed_names() {
        assert!(Name::from_der(&[0x30, 0x02, 0x31, 0x00]).is_err());
        assert!(Name::from_der(&[0x04, 0x00]).is_err());
        assert!(Name::from_der(&[0x30, 0x00, 0x00]).is_err());
    }

    #[test]
    fn reader_rejects_indefinite_and_truncated() {
        let e = DerReader::new(&[0x30, 0x80, 0, 0]).read().unwrap_err();
        assert!(e.detail.contains("it uses an indefinite length"));
        let e = DerReader::new(&[0x30, 0x05, 0x02]).read().unwrap_err();
        assert!(e.detail.contains("it is cut off"));
        assert!(DerReader::new(&[0x1f, 0x01, 0x00]).read().is_err());
        assert!(
            DerReader::new(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff])
                .read()
                .is_err()
        );
        assert!(DerReader::new(&[0x30, 0x85, 1, 0, 0, 0, 0]).read().is_err());
        assert!(DerReader::new(&[]).read().is_err());
    }

    #[test]
    fn reader_offsets_are_absolute_and_non_minimal_lengths_accepted() {
        let buf = [0x30, 0x81, 0x03, 0x02, 0x01, 0x07, 0x05, 0x00];
        let mut r = DerReader::new(&buf);
        let outer = r.read().unwrap();
        assert_eq!((outer.offset, outer.header_len, outer.end()), (0, 3, 6));
        assert!(outer.is_constructed());
        let mut s = DerReader::sub(&outer);
        let i = s.read().unwrap();
        assert_eq!(i.offset, 3);
        assert_eq!(der_util::integer_u32(&i).unwrap(), 7);
        assert!(s.is_empty());
        assert!(s.expect_end().is_ok());
        assert_eq!(r.peek_tag(), Some(0x05));
        assert!(r.read_optional(0x02).unwrap().is_none());
        assert!(r.read_tag(0x02).is_err());
        assert!(r.read_tag(0x05).is_ok());
        assert!(r.read_tag(0x05).is_err());
    }

    #[test]
    fn primitive_helpers() {
        let mut r = DerReader::new(&[0x01, 0x01, 0x05, 0x03, 0x02, 0x04, 0xf0, 0x03, 0x01, 0x01]);
        assert!(der_util::boolean(&r.read().unwrap()).unwrap());
        assert_eq!(
            der_util::bit_string(&r.read().unwrap()).unwrap(),
            (4, &[0xf0][..])
        );
        assert!(der_util::bit_string(&r.read().unwrap()).is_err());
        let t = DerReader::new(&[0x02, 0x01, 0x80]).read().unwrap();
        assert!(der_util::integer_u32(&t).is_err());
        let t = DerReader::new(&[0x02, 0x05, 1, 0, 0, 0, 0]).read().unwrap();
        assert!(der_util::integer_u32(&t).is_err());
        let t = DerReader::new(&[0x06, 0x03, 0x55, 0x04, 0x03])
            .read()
            .unwrap();
        assert_eq!(der_util::oid(&t).unwrap(), oids::AT_COMMON_NAME);
    }
}
