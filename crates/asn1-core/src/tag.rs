//! ASN.1 tags and the node families used for icons and colours.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagClass {
    Universal,
    Application,
    Context,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag {
    pub class: TagClass,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    /// X.680 name of a universal tag, `None` for other classes and unnamed numbers.
    pub fn universal_name(&self) -> Option<&'static str> {
        if self.class != TagClass::Universal {
            return None;
        }
        Some(match self.number {
            1 => "BOOLEAN",
            2 => "INTEGER",
            3 => "BIT STRING",
            4 => "OCTET STRING",
            5 => "NULL",
            6 => "OBJECT IDENTIFIER",
            7 => "ObjectDescriptor",
            8 => "EXTERNAL",
            9 => "REAL",
            10 => "ENUMERATED",
            11 => "EMBEDDED PDV",
            12 => "UTF8String",
            13 => "RELATIVE-OID",
            14 => "TIME",
            16 => "SEQUENCE",
            17 => "SET",
            18 => "NumericString",
            19 => "PrintableString",
            20 => "T61String",
            21 => "VideotexString",
            22 => "IA5String",
            23 => "UTCTime",
            24 => "GeneralizedTime",
            25 => "GraphicString",
            26 => "VisibleString",
            27 => "GeneralString",
            28 => "UniversalString",
            29 => "CHARACTER STRING",
            30 => "BMPString",
            // 31 (DATE) is deliberately unnamed: it shares its value with the
            // multi-byte tag escape, so it shows as "UNIVERSAL 31".
            32 => "TIME-OF-DAY",
            33 => "DATE-TIME",
            34 => "DURATION",
            _ => return None,
        })
    }

    pub fn display_name(&self) -> String {
        match self.class {
            TagClass::Universal => match self.universal_name() {
                Some(n) => n.to_string(),
                None => format!("UNIVERSAL {}", self.number),
            },
            TagClass::Context => format!("[{}]", self.number),
            TagClass::Application => format!("[APPLICATION {}]", self.number),
            TagClass::Private => format!("[PRIVATE {}]", self.number),
        }
    }

    /// Family implied by the tag alone (ignores encapsulation and errors).
    pub fn family(&self) -> NodeFamily {
        match self.class {
            TagClass::Application => NodeFamily::Application,
            TagClass::Context => NodeFamily::Context,
            TagClass::Private => NodeFamily::Private,
            TagClass::Universal => match self.number {
                16 => NodeFamily::Sequence,
                17 => NodeFamily::Set,
                2 => NodeFamily::Integer,
                10 => NodeFamily::Enumerated,
                1 => NodeFamily::Boolean,
                9 => NodeFamily::Real,
                6 | 13 => NodeFamily::Oid,
                7 | 12 | 18..=22 | 25..=28 | 30 => NodeFamily::String,
                23 | 24 | 31..=34 => NodeFamily::Time,
                3 => NodeFamily::BitString,
                4 => NodeFamily::OctetString,
                5 => NodeFamily::Null,
                _ => NodeFamily::Unknown,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeFamily {
    Sequence,
    Set,
    Encapsulated,
    Context,
    Application,
    Private,
    Integer,
    Enumerated,
    Boolean,
    Real,
    Oid,
    String,
    Time,
    BitString,
    OctetString,
    Null,
    Unknown,
    Malformed,
}

impl NodeFamily {
    /// File stem of the chip in `assets/icons/node/`.
    pub fn icon_name(&self) -> &'static str {
        match self {
            NodeFamily::Sequence => "sequence",
            NodeFamily::Set => "set",
            NodeFamily::Encapsulated => "encapsulated",
            NodeFamily::Context => "context",
            NodeFamily::Application => "application",
            NodeFamily::Private => "private",
            NodeFamily::Integer => "integer",
            NodeFamily::Enumerated => "enumerated",
            NodeFamily::Boolean => "boolean",
            NodeFamily::Real => "real",
            NodeFamily::Oid => "oid",
            NodeFamily::String => "string",
            NodeFamily::Time => "time",
            NodeFamily::BitString => "bit-string",
            NodeFamily::OctetString => "octet-string",
            NodeFamily::Null => "null",
            NodeFamily::Unknown => "unknown",
            NodeFamily::Malformed => "malformed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(class: TagClass, number: u32) -> Tag {
        Tag {
            class,
            constructed: false,
            number,
        }
    }

    #[test]
    fn display_names() {
        assert_eq!(t(TagClass::Universal, 16).display_name(), "SEQUENCE");
        assert_eq!(
            t(TagClass::Universal, 6).display_name(),
            "OBJECT IDENTIFIER"
        );
        assert_eq!(t(TagClass::Universal, 23).display_name(), "UTCTime");
        assert_eq!(t(TagClass::Universal, 12).display_name(), "UTF8String");
        assert_eq!(t(TagClass::Context, 0).display_name(), "[0]");
        assert_eq!(
            t(TagClass::Application, 1).display_name(),
            "[APPLICATION 1]"
        );
        assert_eq!(t(TagClass::Private, 2).display_name(), "[PRIVATE 2]");
        assert_eq!(t(TagClass::Universal, 31).display_name(), "UNIVERSAL 31");
    }
    #[test]
    fn families_and_icons_exist() {
        assert_eq!(t(TagClass::Universal, 3).family().icon_name(), "bit-string");
        assert_eq!(t(TagClass::Universal, 24).family(), NodeFamily::Time);
        assert_eq!(t(TagClass::Universal, 8).family(), NodeFamily::Unknown);
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/icons/node/");
        for f in [
            NodeFamily::Sequence,
            NodeFamily::Set,
            NodeFamily::Encapsulated,
            NodeFamily::Context,
            NodeFamily::Application,
            NodeFamily::Private,
            NodeFamily::Integer,
            NodeFamily::Enumerated,
            NodeFamily::Boolean,
            NodeFamily::Real,
            NodeFamily::Oid,
            NodeFamily::String,
            NodeFamily::Time,
            NodeFamily::BitString,
            NodeFamily::OctetString,
            NodeFamily::Null,
            NodeFamily::Unknown,
            NodeFamily::Malformed,
        ] {
            let p = format!("{dir}{}.svg", f.icon_name());
            assert!(std::path::Path::new(&p).exists(), "{p}");
        }
    }
}
