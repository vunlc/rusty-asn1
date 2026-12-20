//! Typed decoding and plain-language display of X.509 extensions.
//!
//! Extension values are read with this crate's own DER reader, so a hostile
//! value can't panic and the amount of work stays linear in its size. Every
//! list is capped (see [`MAX_ITEMS`]) and a longer one is an error, never a
//! silent truncation. A value that can't be decoded is reported as a
//! `ParseError` by the typed accessors and as `ExtDisplay::error` by
//! `describe`; callers that validate certificates must treat an unreadable
//! critical extension as a failure.

use crate::ParseError;
use crate::cert::{Certificate, Extension, colon_hex, relabel};
use crate::crl::{Crl, RevocationReason, crl_number_text};
use crate::der_util::{self, DerReader, Tlv};
use crate::name::{Atv, Name, escape_value, sanitize_text};
use crate::oids;
use crate::time::{self, parse_generalized_time};
use const_oid::ObjectIdentifier;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The most list items (names, policies, qualifiers, subtrees, access
/// descriptions) one extension may hold. It bounds both memory and display
/// work for a hostile value.
pub const MAX_ITEMS: usize = 4096;

const UNREADABLE_QUALIFIER: &str = "Qualifier: can't be read";

fn err(detail: impl Into<String>) -> ParseError {
    ParseError {
        what: "extension",
        detail: detail.into(),
    }
}

/// Counts list items across a whole extension value.
struct Budget(usize);

impl Budget {
    fn new() -> Budget {
        Budget(MAX_ITEMS)
    }

    fn spend(&mut self) -> Result<(), ParseError> {
        if self.0 == 0 {
            return Err(err(format!("it has more than {MAX_ITEMS} entries")));
        }
        self.0 -= 1;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u32>,
}

/// Key usage bits. Bit `i` is the RFC 5280 bit `i`: 0 digitalSignature to
/// 8 decipherOnly.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyUsage(pub u16);

const KEY_USAGE_LABELS: [&str; 9] = [
    "Digital signature",
    "Non-repudiation",
    "Key encipherment",
    "Data encipherment",
    "Key agreement",
    "Certificate signing",
    "CRL signing",
    "Encipher only",
    "Decipher only",
];

impl KeyUsage {
    pub fn has(&self, bit: u8) -> bool {
        bit < 16 && self.0 & (1 << bit) != 0
    }

    pub fn labels(&self) -> Vec<&'static str> {
        KEY_USAGE_LABELS
            .iter()
            .enumerate()
            .filter(|(i, _)| self.has(*i as u8))
            .map(|(_, l)| *l)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GeneralName {
    Dns(String),
    Email(String),
    Uri(String),
    Ip(Vec<u8>),
    Directory(Name),
    /// `otherName`, `x400Address`, `ediPartyName` or `registeredID`.
    Other(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Constraint {
    Dns(String),
    Email(String),
    Uri(String),
    Ip { addr: Vec<u8>, mask: Vec<u8> },
    Directory(Name),
    Other(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub struct NameConstraints {
    pub permitted: Vec<Constraint>,
    pub excluded: Vec<Constraint>,
    /// Some subtree has `minimum` other than 0, or a `maximum`.
    pub has_min_max: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub oid: ObjectIdentifier,
    /// Display text only: `CPS: {uri}` or `Notice: {text}`. Already escaped
    /// for display.
    pub qualifiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DistributionPoint {
    /// The URIs among `names`.
    pub urls: Vec<String>,
    /// Every name of a fullName.
    pub names: Vec<GeneralName>,
    pub relative_name: bool,
    pub has_reasons: bool,
    pub has_crl_issuer: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AccessMethod {
    Ocsp,
    CaIssuers,
    Other(ObjectIdentifier),
}

#[derive(Debug, Clone, PartialEq)]
pub struct AccessDescription {
    pub method: AccessMethod,
    pub location: GeneralName,
}

/// An issuing distribution point CRL extension.
#[derive(Debug, Clone, PartialEq)]
pub struct Idp {
    /// `Some` when `distributionPoint` is a fullName.
    pub full_names: Option<Vec<GeneralName>>,
    /// `distributionPoint` is a nameRelativeToCRLIssuer.
    pub relative_name: bool,
    pub only_user: bool,
    pub only_ca: bool,
    pub only_some_reasons: bool,
    pub indirect: bool,
    pub only_attribute: bool,
}

/// One extension, ready for the UI.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtDisplay {
    pub oid: String,
    pub name: Option<&'static str>,
    pub critical: bool,
    pub summary: String,
    pub details: Vec<(String, String)>,
    /// Set when the value could not be decoded.
    pub error: Option<String>,
}

// ----- primitive readers -----

/// The one TLV with `tag` that makes up `value`.
fn single(value: &[u8], tag: u8) -> Result<Tlv<'_>, ParseError> {
    let mut r = DerReader::new(value);
    let t = r.read_tag(tag)?;
    r.expect_end()?;
    Ok(t)
}

/// An implicitly tagged INTEGER that fits in a `u32`.
fn implicit_u32(t: &Tlv) -> Result<u32, ParseError> {
    der_util::integer_u32(&Tlv { tag: 0x02, ..*t })
}

fn ia5(value: &[u8]) -> Result<String, ParseError> {
    if !value.is_ascii() {
        return Err(err("a name has characters outside ASCII"));
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

/// An implicitly tagged BOOLEAN.
fn implicit_bool(tlv: &Tlv) -> Result<bool, ParseError> {
    match tlv.value {
        [b] => Ok(*b != 0),
        _ => Err(err("a BOOLEAN must be one byte")),
    }
}

/// A DisplayText or other directory string, as text.
fn display_text(tlv: &Tlv) -> Option<String> {
    let tag = match tlv.tag {
        0x1a => 0x16, // VisibleString is ASCII, like IA5String.
        t @ (0x16 | 0x0c | 0x1e) => t,
        _ => return None,
    };
    Atv {
        oid: oids::AT_COMMON_NAME,
        tag,
        value: tlv.value.to_vec(),
    }
    .text()
}

fn bit_flags(tlv: &Tlv, count: usize) -> Result<Vec<bool>, ParseError> {
    let (_, bytes) = der_util::bit_string(tlv)?;
    Ok((0..count)
        .map(|i| bytes.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0))
        .collect())
}

// ----- general names -----

/// Reads one GeneralName. `ip_lens` are the accepted iPAddress lengths.
fn general_name(tlv: &Tlv, ip_lens: &[usize]) -> Result<GeneralName, ParseError> {
    Ok(match tlv.tag {
        0xa0 => GeneralName::Other("otherName"),
        0x81 => GeneralName::Email(ia5(tlv.value)?),
        0x82 => GeneralName::Dns(ia5(tlv.value)?),
        0xa3 => GeneralName::Other("x400Address"),
        0xa4 => {
            let mut r = DerReader::sub(tlv);
            let name = Name::from_tlv(&r.read_tag(0x30)?)?;
            r.expect_end()?;
            GeneralName::Directory(name)
        }
        0xa5 => GeneralName::Other("ediPartyName"),
        0x86 => GeneralName::Uri(ia5(tlv.value)?),
        0x87 => {
            if !ip_lens.contains(&tlv.value.len()) {
                return Err(err(format!(
                    "an iPAddress has {} bytes, which is not a valid length",
                    tlv.value.len()
                )));
            }
            GeneralName::Ip(tlv.value.to_vec())
        }
        0x88 => {
            ObjectIdentifier::from_bytes(tlv.value)
                .map_err(|_| err("a registeredID is not a valid object identifier"))?;
            GeneralName::Other("registeredID")
        }
        t => return Err(err(format!("a name has the unknown tag 0x{t:02x}"))),
    })
}

/// Every GeneralName in `r`, which must hold at least one.
fn general_names(
    mut r: DerReader,
    budget: &mut Budget,
    ip_lens: &[usize],
) -> Result<Vec<GeneralName>, ParseError> {
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        out.push(general_name(&r.read()?, ip_lens)?);
    }
    if out.is_empty() {
        return Err(err("it has no names"));
    }
    Ok(out)
}

const NAME_IP_LENS: [usize; 2] = [4, 16];

fn decode_general_names(value: &[u8]) -> Result<Vec<GeneralName>, ParseError> {
    let seq = single(value, 0x30)?;
    general_names(DerReader::sub(&seq), &mut Budget::new(), &NAME_IP_LENS)
}

pub(crate) fn decode_san(value: &[u8]) -> Result<Vec<GeneralName>, ParseError> {
    decode_general_names(value)
}

/// The first dNSName of a subjectAltName value, without decoding the rest.
pub(crate) fn first_san_dns(value: &[u8]) -> Option<String> {
    let seq = single(value, 0x30).ok()?;
    let mut r = DerReader::sub(&seq);
    for _ in 0..MAX_ITEMS {
        let t = r.read().ok()?;
        if t.tag == 0x82 {
            return ia5(t.value).ok();
        }
    }
    None
}

// ----- individual extensions -----

fn decode_basic_constraints(value: &[u8]) -> Result<BasicConstraints, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let ca = match r.read_optional(0x01)? {
        Some(b) => der_util::boolean(&b)?,
        None => false,
    };
    let path_len = match r.read_optional(0x02)? {
        Some(i) => Some(der_util::integer_u32(&i)?),
        None => None,
    };
    r.expect_end()?;
    Ok(BasicConstraints { ca, path_len })
}

fn decode_key_usage(value: &[u8]) -> Result<KeyUsage, ParseError> {
    let flags = bit_flags(&single(value, 0x03)?, KEY_USAGE_LABELS.len())?;
    if !flags.contains(&true) {
        return Err(err("it has no usage bits set"));
    }
    Ok(KeyUsage(
        flags
            .iter()
            .enumerate()
            .filter(|(_, set)| **set)
            .fold(0u16, |acc, (i, _)| acc | (1 << i)),
    ))
}

fn decode_oid_list(value: &[u8]) -> Result<Vec<ObjectIdentifier>, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        out.push(der_util::oid(&r.read()?)?);
    }
    if out.is_empty() {
        return Err(err("it lists nothing"));
    }
    Ok(out)
}

fn constraint(base: GeneralName) -> Result<Constraint, ParseError> {
    Ok(match base {
        GeneralName::Dns(s) => Constraint::Dns(s),
        GeneralName::Email(s) => Constraint::Email(s),
        GeneralName::Uri(s) => Constraint::Uri(s),
        GeneralName::Directory(n) => Constraint::Directory(n),
        GeneralName::Other(f) => Constraint::Other(f),
        GeneralName::Ip(b) => {
            let (addr, mask) = b.split_at(b.len() / 2);
            Constraint::Ip {
                addr: addr.to_vec(),
                mask: mask.to_vec(),
            }
        }
    })
}

fn subtrees(
    tlv: &Tlv,
    budget: &mut Budget,
    has_min_max: &mut bool,
) -> Result<Vec<Constraint>, ParseError> {
    let mut r = DerReader::sub(tlv);
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        let st = r.read_tag(0x30)?;
        let mut s = DerReader::sub(&st);
        let base = general_name(&s.read()?, &[8, 32])?;
        if let Some(min) = s.read_optional(0x80)?
            && implicit_u32(&min)? != 0
        {
            *has_min_max = true;
        }
        if let Some(max) = s.read_optional(0x81)? {
            implicit_u32(&max)?;
            *has_min_max = true;
        }
        s.expect_end()?;
        out.push(constraint(base)?);
    }
    if out.is_empty() {
        return Err(err("a subtree list is empty"));
    }
    Ok(out)
}

fn decode_name_constraints(value: &[u8]) -> Result<NameConstraints, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let mut has_min_max = false;
    let permitted = match r.read_optional(0xa0)? {
        Some(t) => Some(subtrees(&t, &mut budget, &mut has_min_max)?),
        None => None,
    };
    let excluded = match r.read_optional(0xa1)? {
        Some(t) => Some(subtrees(&t, &mut budget, &mut has_min_max)?),
        None => None,
    };
    r.expect_end()?;
    if permitted.is_none() && excluded.is_none() {
        return Err(err("it has neither permitted nor excluded subtrees"));
    }
    Ok(NameConstraints {
        permitted: permitted.unwrap_or_default(),
        excluded: excluded.unwrap_or_default(),
        has_min_max,
    })
}

fn notice_ref(tlv: &Tlv) -> Option<String> {
    let mut r = DerReader::sub(tlv);
    let org = display_text(&r.read().ok()?)?;
    let nums = r.read_tag(0x30).ok()?;
    r.expect_end().ok()?;
    let mut n = DerReader::sub(&nums);
    let mut shown = Vec::new();
    while !n.is_empty() {
        if shown.len() == 16 {
            shown.push("\u{2026}".to_string());
            break;
        }
        let i = n.read_tag(0x02).ok()?;
        if i.value.is_empty() || i.value[0] & 0x80 != 0 {
            return None;
        }
        shown.push(crate::crl::crl_number_text(i.value));
    }
    let org = sanitize_text(&org);
    Some(if shown.is_empty() {
        org
    } else {
        format!("{org}, notice {}", shown.join(", "))
    })
}

fn user_notice(tlv: &Tlv) -> Option<String> {
    if tlv.tag != 0x30 {
        return None;
    }
    let mut r = DerReader::sub(tlv);
    let reference = if r.peek_tag() == Some(0x30) {
        Some(notice_ref(&r.read().ok()?)?)
    } else {
        None
    };
    let explicit = if r.is_empty() {
        None
    } else {
        Some(sanitize_text(&display_text(&r.read().ok()?)?))
    };
    r.expect_end().ok()?;
    Some(match (explicit, reference) {
        (Some(e), Some(n)) => format!("{e} ({n})"),
        (Some(e), None) => e,
        (None, Some(n)) => n,
        (None, None) => "(empty)".to_string(),
    })
}

/// One PolicyQualifierInfo as display text. A qualifier that can't be read
/// gives a marker string, never an error: the policy it belongs to stays visible.
fn qualifier_text(q: &Tlv) -> String {
    let read = || -> Option<String> {
        if q.tag != 0x30 {
            return None;
        }
        let mut r = DerReader::sub(q);
        let id = der_util::oid(&r.read().ok()?).ok()?;
        let value = r.read().ok()?;
        if !r.is_empty() {
            return None;
        }
        if id == oids::QT_CPS {
            (value.tag == 0x16).then(|| format!("CPS: {}", sanitize_text(&ia5_lossy(value.value))))
        } else if id == oids::QT_UNOTICE {
            user_notice(&value).map(|t| format!("Notice: {t}"))
        } else {
            Some(format!("Qualifier {id}"))
        }
    };
    read().unwrap_or_else(|| UNREADABLE_QUALIFIER.to_string())
}

fn ia5_lossy(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/// The qualifiers that follow a policy identifier. Only running out of the
/// item budget is an error.
fn qualifiers(p: &mut DerReader, budget: &mut Budget) -> Result<Vec<String>, ParseError> {
    let mut out = Vec::new();
    let list = match p.read() {
        Ok(t) if t.tag == 0x30 => t,
        _ => return Ok(vec![UNREADABLE_QUALIFIER.to_string()]),
    };
    let mut r = DerReader::sub(&list);
    while !r.is_empty() {
        budget.spend()?;
        match r.read() {
            Ok(q) => out.push(qualifier_text(&q)),
            Err(_) => {
                out.push(UNREADABLE_QUALIFIER.to_string());
                break;
            }
        }
    }
    if !p.is_empty() {
        out.push(UNREADABLE_QUALIFIER.to_string());
    }
    Ok(out)
}

fn decode_policies(value: &[u8]) -> Result<Vec<Policy>, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        let info = r.read_tag(0x30)?;
        let mut p = DerReader::sub(&info);
        let oid = der_util::oid(&p.read()?)?;
        let qualifiers = if p.is_empty() {
            Vec::new()
        } else {
            qualifiers(&mut p, &mut budget)?
        };
        out.push(Policy { oid, qualifiers });
    }
    if out.is_empty() {
        return Err(err("it lists no policies"));
    }
    Ok(out)
}

/// Reads a DistributionPointName: the names of a fullName, or `None` for a
/// nameRelativeToCRLIssuer.
fn distribution_point_name(
    tlv: &Tlv,
    budget: &mut Budget,
) -> Result<Option<Vec<GeneralName>>, ParseError> {
    let mut r = DerReader::sub(tlv);
    let choice = r.read()?;
    r.expect_end()?;
    match choice.tag {
        0xa0 => Ok(Some(general_names(
            DerReader::sub(&choice),
            budget,
            &NAME_IP_LENS,
        )?)),
        0xa1 => {
            // RelativeDistinguishedName: a non-empty SET of attributes.
            let mut s = DerReader::sub(&choice);
            if s.is_empty() {
                return Err(err("a relative name is empty"));
            }
            while !s.is_empty() {
                budget.spend()?;
                s.read_tag(0x30)?;
            }
            Ok(None)
        }
        t => Err(err(format!(
            "a distribution point name has the unknown tag 0x{t:02x}"
        ))),
    }
}

fn decode_crl_dps(value: &[u8]) -> Result<Vec<DistributionPoint>, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        let dp = r.read_tag(0x30)?;
        let mut d = DerReader::sub(&dp);
        let mut names = Vec::new();
        let mut relative_name = false;
        if let Some(t) = d.read_optional(0xa0)? {
            match distribution_point_name(&t, &mut budget)? {
                Some(n) => names = n,
                None => relative_name = true,
            }
        }
        let has_reasons = match d.read_optional(0x81)? {
            Some(t) => {
                der_util::bit_string(&Tlv { tag: 0x03, ..t })?;
                true
            }
            None => false,
        };
        let has_crl_issuer = match d.read_optional(0xa2)? {
            Some(t) => {
                general_names(DerReader::sub(&t), &mut budget, &NAME_IP_LENS)?;
                true
            }
            None => false,
        };
        d.expect_end()?;
        if names.is_empty() && !relative_name && !has_crl_issuer {
            return Err(err(
                "a distribution point names neither a location nor a CRL issuer",
            ));
        }
        let urls = names
            .iter()
            .filter_map(|n| match n {
                GeneralName::Uri(u) => Some(u.clone()),
                _ => None,
            })
            .collect();
        out.push(DistributionPoint {
            urls,
            names,
            relative_name,
            has_reasons,
            has_crl_issuer,
        });
    }
    if out.is_empty() {
        return Err(err("it lists no distribution points"));
    }
    Ok(out)
}

fn decode_access(value: &[u8]) -> Result<Vec<AccessDescription>, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let mut out = Vec::new();
    while !r.is_empty() {
        budget.spend()?;
        let ad = r.read_tag(0x30)?;
        let mut a = DerReader::sub(&ad);
        let oid = der_util::oid(&a.read()?)?;
        let location = general_name(&a.read()?, &NAME_IP_LENS)?;
        a.expect_end()?;
        let method = if oid == oids::AD_OCSP {
            AccessMethod::Ocsp
        } else if oid == oids::AD_CA_ISSUERS {
            AccessMethod::CaIssuers
        } else {
            AccessMethod::Other(oid)
        };
        out.push(AccessDescription { method, location });
    }
    if out.is_empty() {
        return Err(err("it lists nothing"));
    }
    Ok(out)
}

/// The keyIdentifier of an authorityKeyIdentifier value, if it has one.
///
/// This is lenient on purpose: it is a hint for path building, never a
/// security check. The authorityCertIssuer and authorityCertSerialNumber that
/// follow are only checked for DER framing (at most 8 elements), not decoded.
fn decode_aki(value: &[u8]) -> Result<Option<Vec<u8>>, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let key_id = r.read_optional(0x80)?.map(|t| t.value.to_vec());
    for _ in 0..8 {
        if r.is_empty() {
            break;
        }
        r.read()?;
    }
    r.expect_end()?;
    Ok(key_id)
}

fn flag(r: &mut DerReader, tag: u8) -> Result<bool, ParseError> {
    Ok(match r.read_optional(tag)? {
        Some(t) => implicit_bool(&t)?,
        None => false,
    })
}

fn decode_idp(value: &[u8]) -> Result<Idp, ParseError> {
    let seq = single(value, 0x30)?;
    let mut r = DerReader::sub(&seq);
    let mut budget = Budget::new();
    let (full_names, relative_name) = match r.read_optional(0xa0)? {
        Some(t) => match distribution_point_name(&t, &mut budget)? {
            Some(n) => (Some(n), false),
            None => (None, true),
        },
        None => (None, false),
    };
    let only_user = flag(&mut r, 0x81)?;
    let only_ca = flag(&mut r, 0x82)?;
    let only_some_reasons = match r.read_optional(0x83)? {
        Some(t) => {
            der_util::bit_string(&Tlv { tag: 0x03, ..t })?;
            true
        }
        None => false,
    };
    let indirect = flag(&mut r, 0x84)?;
    let only_attribute = flag(&mut r, 0x85)?;
    r.expect_end()?;
    Ok(Idp {
        full_names,
        relative_name,
        only_user,
        only_ca,
        only_some_reasons,
        indirect,
        only_attribute,
    })
}

// ----- accessors -----

fn decode_with<T>(
    ext: Option<&Extension>,
    f: impl Fn(&[u8]) -> Result<T, ParseError>,
) -> Result<Option<T>, ParseError> {
    match ext {
        None => Ok(None),
        Some(e) => f(&e.value).map(Some).map_err(relabel("extension")),
    }
}

impl Certificate {
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, ParseError> {
        decode_with(
            self.extension(&oids::BASIC_CONSTRAINTS),
            decode_basic_constraints,
        )
    }

    pub fn key_usage(&self) -> Result<Option<KeyUsage>, ParseError> {
        decode_with(self.extension(&oids::KEY_USAGE), decode_key_usage)
    }

    pub fn ext_key_usage(&self) -> Result<Option<Vec<ObjectIdentifier>>, ParseError> {
        decode_with(self.extension(&oids::EXT_KEY_USAGE), decode_oid_list)
    }

    pub fn subject_alt_names(&self) -> Result<Option<Vec<GeneralName>>, ParseError> {
        decode_with(self.extension(&oids::SUBJECT_ALT_NAME), decode_san)
    }

    pub fn issuer_alt_names(&self) -> Result<Option<Vec<GeneralName>>, ParseError> {
        decode_with(self.extension(&oids::ISSUER_ALT_NAME), decode_general_names)
    }

    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, ParseError> {
        decode_with(
            self.extension(&oids::NAME_CONSTRAINTS),
            decode_name_constraints,
        )
    }

    pub fn policies(&self) -> Result<Option<Vec<Policy>>, ParseError> {
        decode_with(self.extension(&oids::CERTIFICATE_POLICIES), decode_policies)
    }

    pub fn crl_distribution_points(&self) -> Result<Option<Vec<DistributionPoint>>, ParseError> {
        decode_with(
            self.extension(&oids::CRL_DISTRIBUTION_POINTS),
            decode_crl_dps,
        )
    }

    pub fn authority_info_access(&self) -> Result<Option<Vec<AccessDescription>>, ParseError> {
        decode_with(self.extension(&oids::AUTHORITY_INFO_ACCESS), decode_access)
    }

    pub fn subject_key_id(&self) -> Option<Vec<u8>> {
        let e = self.extension(&oids::SUBJECT_KEY_IDENTIFIER)?;
        single(&e.value, 0x04).ok().map(|t| t.value.to_vec())
    }

    /// The keyIdentifier of the authority key identifier extension.
    pub fn authority_key_id(&self) -> Option<Vec<u8>> {
        let e = self.extension(&oids::AUTHORITY_KEY_IDENTIFIER)?;
        decode_aki(&e.value).ok().flatten()
    }
}

impl Crl {
    pub fn issuing_distribution_point(&self) -> Result<Option<Idp>, ParseError> {
        decode_with(
            self.extension(&oids::ISSUING_DISTRIBUTION_POINT),
            decode_idp,
        )
    }

    /// Whether this is a delta CRL. A malformed deltaCRLIndicator still counts:
    /// treating it as a base CRL could hide revocations.
    pub fn is_delta(&self) -> bool {
        self.extension(&oids::DELTA_CRL_INDICATOR).is_some()
    }

    /// The keyIdentifier of the authority key identifier extension. A hint
    /// for finding the CRL's signer, never a security check.
    pub fn authority_key_id(&self) -> Option<Vec<u8>> {
        let e = self.extension(&oids::AUTHORITY_KEY_IDENTIFIER)?;
        decode_aki(&e.value).ok().flatten()
    }
}

// ----- display -----

type Rows = Vec<(String, String)>;

fn row(key: &str, value: impl Into<String>) -> (String, String) {
    (key.to_string(), value.into())
}

fn ip_text(b: &[u8]) -> String {
    match b.len() {
        4 => Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Ipv6Addr::from(a).to_string()
        }
        _ => hex::encode_upper(b),
    }
}

/// `192.0.2.0/24`, or `addr/mask` when the mask is not a prefix.
fn cidr_text(addr: &[u8], mask: &[u8]) -> String {
    let mut ones = 0u32;
    let mut seen_zero = false;
    let mut contiguous = true;
    for byte in mask {
        for bit in (0..8).rev() {
            if byte >> bit & 1 == 1 {
                contiguous &= !seen_zero;
                ones += 1;
            } else {
                seen_zero = true;
            }
        }
    }
    if contiguous {
        format!("{}/{ones}", ip_text(addr))
    } else {
        format!("{}/{}", ip_text(addr), ip_text(mask))
    }
}

/// A label and the escaped value of a name.
fn name_parts(n: &GeneralName, summary: bool) -> (&'static str, String) {
    match n {
        GeneralName::Dns(s) => ("DNS", text_value(s, summary)),
        GeneralName::Email(s) => ("Email", text_value(s, summary)),
        GeneralName::Uri(s) => ("URI", uri_value(s, summary)),
        GeneralName::Ip(b) => ("IP", ip_text(b)),
        GeneralName::Directory(n) => ("DN", n.display()),
        GeneralName::Other(f) => ("Other", (*f).to_string()),
    }
}

/// A dNSName or rfc822Name. Commas are never legal in one, so a summary
/// escapes them (with the rest of the DN escaping) to keep a hostile value from
/// faking list entries. A detail row holds one value and only drops
/// invisible and control characters.
fn text_value(s: &str, summary: bool) -> String {
    if summary {
        escape_value(s)
    } else {
        sanitize_text(s)
    }
}

/// A URI. URIs may contain commas (LDAP URLs always do), so they are never
/// escaped as DN values. In a summary, which is joined with `, ` and `; `, a
/// URI that holds any character that could forge structure (a comma,
/// semicolon, quote or space) is shown in double quotes, with `"` written as
/// `\"` (backslashes are already doubled by `sanitize_text`). A URI without
/// those characters can't be mistaken for several entries and stays plain.
fn uri_value(s: &str, summary: bool) -> String {
    let text = sanitize_text(s);
    if summary && text.contains([',', ';', '"', ' ']) {
        format!("\"{}\"", text.replace('"', "\\\""))
    } else {
        text
    }
}

fn constraint_parts(c: &Constraint, summary: bool) -> (&'static str, String) {
    match c {
        Constraint::Dns(s) => ("DNS", text_value(s, summary)),
        Constraint::Email(s) => ("Email", text_value(s, summary)),
        Constraint::Uri(s) => ("URI", uri_value(s, summary)),
        Constraint::Ip { addr, mask } => ("IP", cidr_text(addr, mask)),
        Constraint::Directory(n) => ("DN", n.display()),
        Constraint::Other(f) => ("Other", (*f).to_string()),
    }
}

fn join_parts(parts: impl Iterator<Item = (&'static str, String)>) -> String {
    parts
        .map(|(l, v)| format!("{l}: {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn name_rows(names: &[GeneralName]) -> Rows {
    names
        .iter()
        .map(|n| name_parts(n, false))
        .map(|(l, v)| row(l, v))
        .collect()
}

fn names_summary(names: &[GeneralName]) -> (String, Rows) {
    (
        join_parts(names.iter().map(|n| name_parts(n, true))),
        name_rows(names),
    )
}

/// The URL of a URI name, else the labelled name.
fn location_text(n: &GeneralName, summary: bool) -> String {
    match n {
        GeneralName::Uri(u) => uri_value(u, summary),
        other => {
            let (l, v) = name_parts(other, summary);
            format!("{l}: {v}")
        }
    }
}

fn policy_text(o: &ObjectIdentifier) -> String {
    if *o == oids::ANY_POLICY {
        "anyPolicy".to_string()
    } else {
        o.to_string()
    }
}

pub(crate) fn eku_text(o: &ObjectIdentifier) -> String {
    let known = [
        (oids::EKU_SERVER_AUTH, "TLS server"),
        (oids::EKU_CLIENT_AUTH, "TLS client"),
        (oids::EKU_CODE_SIGNING, "Code signing"),
        (oids::EKU_EMAIL_PROTECTION, "Email protection"),
        (oids::EKU_TIME_STAMPING, "Time stamping"),
        (oids::EKU_OCSP_SIGNING, "OCSP signing"),
        (oids::ANY_EXTENDED_KEY_USAGE, "Any purpose"),
    ];
    known
        .iter()
        .find(|(k, _)| k == o)
        .map_or_else(|| o.to_string(), |(_, n)| (*n).to_string())
}

pub(crate) fn ext_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    let table: &[(ObjectIdentifier, &str)] = &[
        (oids::BASIC_CONSTRAINTS, "Basic constraints"),
        (oids::KEY_USAGE, "Key usage"),
        (oids::EXT_KEY_USAGE, "Extended key usage"),
        (oids::SUBJECT_ALT_NAME, "Subject alternative name"),
        (oids::ISSUER_ALT_NAME, "Issuer alternative name"),
        (oids::SUBJECT_KEY_IDENTIFIER, "Subject key identifier"),
        (oids::AUTHORITY_KEY_IDENTIFIER, "Authority key identifier"),
        (oids::CRL_DISTRIBUTION_POINTS, "CRL distribution points"),
        (oids::FRESHEST_CRL, "Freshest CRL"),
        (oids::AUTHORITY_INFO_ACCESS, "Authority info access"),
        (oids::SUBJECT_INFO_ACCESS, "Subject info access"),
        (oids::CERTIFICATE_POLICIES, "Certificate policies"),
        (oids::POLICY_MAPPINGS, "Policy mappings"),
        (oids::POLICY_CONSTRAINTS, "Policy constraints"),
        (oids::INHIBIT_ANY_POLICY, "Inhibit any policy"),
        (oids::NAME_CONSTRAINTS, "Name constraints"),
        (oids::CT_PRECERT_SCTS, "Certificate transparency"),
        (oids::OCSP_NO_CHECK, "OCSP no check"),
        (oids::PRIVATE_KEY_USAGE_PERIOD, "Private key usage period"),
        (
            oids::SUBJECT_DIRECTORY_ATTRIBUTES,
            "Subject directory attributes",
        ),
        (oids::CRL_NUMBER, "CRL number"),
        (oids::DELTA_CRL_INDICATOR, "Delta CRL indicator"),
        (
            oids::ISSUING_DISTRIBUTION_POINT,
            "Issuing distribution point",
        ),
        (oids::REASON_CODE, "Reason"),
        (oids::INVALIDITY_DATE, "Invalidity date"),
        (oids::CERTIFICATE_ISSUER, "Certificate issuer"),
        (oids::NETSCAPE_CERT_TYPE, "Netscape certificate type"),
        (oids::NETSCAPE_BASE_URL, "Netscape base URL"),
        (oids::NETSCAPE_REVOCATION_URL, "Netscape revocation URL"),
        (
            oids::NETSCAPE_CA_REVOCATION_URL,
            "Netscape CA revocation URL",
        ),
        (oids::NETSCAPE_RENEWAL_URL, "Netscape renewal URL"),
        (oids::NETSCAPE_CA_POLICY_URL, "Netscape CA policy URL"),
        (oids::NETSCAPE_SSL_SERVER_NAME, "Netscape SSL server name"),
        (oids::NETSCAPE_COMMENT, "Netscape comment"),
    ];
    table.iter().find(|(o, _)| o == oid).map(|(_, n)| *n)
}

const NETSCAPE_TYPE_LABELS: [&str; 8] = [
    "SSL client",
    "SSL server",
    "S/MIME",
    "Object signing",
    "Reserved",
    "SSL CA",
    "S/MIME CA",
    "Object signing CA",
];

fn is_netscape_string(oid: &ObjectIdentifier) -> bool {
    [
        oids::NETSCAPE_BASE_URL,
        oids::NETSCAPE_REVOCATION_URL,
        oids::NETSCAPE_CA_REVOCATION_URL,
        oids::NETSCAPE_RENEWAL_URL,
        oids::NETSCAPE_CA_POLICY_URL,
        oids::NETSCAPE_SSL_SERVER_NAME,
        oids::NETSCAPE_COMMENT,
    ]
    .contains(oid)
}

/// Upper-cases the first character, for summaries built from lower-case parts.
fn capitalise(s: String) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect(),
        None => s,
    }
}

fn plain(summary: impl Into<String>) -> (String, Rows) {
    (summary.into(), Vec::new())
}

fn generalized(tlv: &Tlv) -> Result<String, ParseError> {
    if tlv.tag != 0x18 {
        return Err(err("a GeneralizedTime was expected"));
    }
    Ok(time::display(parse_generalized_time(tlv.value)?))
}

fn summarize(ext: &Extension) -> Result<(String, Rows), ParseError> {
    let v = &ext.value[..];
    let oid = &ext.oid;
    if *oid == oids::BASIC_CONSTRAINTS {
        let bc = decode_basic_constraints(v)?;
        let summary = match (bc.ca, bc.path_len) {
            (false, _) => "Not a CA".to_string(),
            (true, None) => "CA, no path length limit".to_string(),
            (true, Some(n)) => format!("CA, path length {n}"),
        };
        let mut rows = vec![row("CA", if bc.ca { "Yes" } else { "No" })];
        if let Some(n) = bc.path_len {
            rows.push(row("Path length", n.to_string()));
        }
        Ok((summary, rows))
    } else if *oid == oids::KEY_USAGE {
        let labels = decode_key_usage(v)?.labels();
        let rows = labels.iter().map(|l| row("Usage", *l)).collect();
        Ok((labels.join(", "), rows))
    } else if *oid == oids::EXT_KEY_USAGE {
        let names: Vec<String> = decode_oid_list(v)?.iter().map(eku_text).collect();
        let rows = names.iter().map(|n| row("Purpose", n.as_str())).collect();
        Ok((names.join(", "), rows))
    } else if *oid == oids::SUBJECT_ALT_NAME
        || *oid == oids::ISSUER_ALT_NAME
        || *oid == oids::CERTIFICATE_ISSUER
    {
        Ok(names_summary(&decode_general_names(v)?))
    } else if *oid == oids::SUBJECT_KEY_IDENTIFIER {
        let id = colon_hex(single(v, 0x04)?.value);
        Ok((id.clone(), vec![row("Key ID", id)]))
    } else if *oid == oids::AUTHORITY_KEY_IDENTIFIER {
        match decode_aki(v)? {
            Some(id) => {
                let id = colon_hex(&id);
                Ok((id.clone(), vec![row("Key ID", id)]))
            }
            None => Ok(plain("No key identifier")),
        }
    } else if *oid == oids::CRL_DISTRIBUTION_POINTS || *oid == oids::FRESHEST_CRL {
        let dps = decode_crl_dps(v)?;
        let mut urls = Vec::new();
        let mut rows = Rows::new();
        for dp in &dps {
            for n in &dp.names {
                let (l, val) = name_parts(n, false);
                rows.push(row(l, val));
                if matches!(n, GeneralName::Uri(_)) {
                    urls.push(name_parts(n, true).1);
                }
            }
            if dp.relative_name {
                rows.push(row("Relative name", "Yes"));
            }
            if dp.has_reasons {
                rows.push(row("Reasons", "Limited to some reasons"));
            }
            if dp.has_crl_issuer {
                rows.push(row("CRL issuer", "Named"));
            }
        }
        let summary = if urls.is_empty() {
            "No URLs".to_string()
        } else {
            urls.join(", ")
        };
        Ok((summary, rows))
    } else if *oid == oids::AUTHORITY_INFO_ACCESS || *oid == oids::SUBJECT_INFO_ACCESS {
        let items = decode_access(v)?;
        let mut parts = Vec::new();
        let mut rows = Rows::new();
        for a in &items {
            let label = match &a.method {
                AccessMethod::Ocsp => "OCSP".to_string(),
                AccessMethod::CaIssuers => "CA issuers".to_string(),
                AccessMethod::Other(o) if *o == oids::AD_CA_REPOSITORY => {
                    "CA repository".to_string()
                }
                AccessMethod::Other(o) => o.to_string(),
            };
            parts.push(format!("{label}: {}", location_text(&a.location, true)));
            rows.push(row(&label, location_text(&a.location, false)));
        }
        Ok((parts.join(", "), rows))
    } else if *oid == oids::CERTIFICATE_POLICIES {
        let pols = decode_policies(v)?;
        let mut rows = Rows::new();
        for p in &pols {
            rows.push(row("Policy", policy_text(&p.oid)));
            rows.extend(p.qualifiers.iter().map(|q| row("Qualifier", q.as_str())));
        }
        let names: Vec<String> = pols.iter().map(|p| policy_text(&p.oid)).collect();
        Ok((names.join(", "), rows))
    } else if *oid == oids::POLICY_MAPPINGS {
        let seq = single(v, 0x30)?;
        let mut r = DerReader::sub(&seq);
        let mut budget = Budget::new();
        let mut parts = Vec::new();
        while !r.is_empty() {
            budget.spend()?;
            let m = r.read_tag(0x30)?;
            let mut m = DerReader::sub(&m);
            let issuer = der_util::oid(&m.read()?)?;
            let subject = der_util::oid(&m.read()?)?;
            m.expect_end()?;
            parts.push(format!(
                "{} \u{2192} {}",
                policy_text(&issuer),
                policy_text(&subject)
            ));
        }
        if parts.is_empty() {
            return Err(err("it lists no mappings"));
        }
        let rows = parts.iter().map(|p| row("Mapping", p.as_str())).collect();
        Ok((parts.join(", "), rows))
    } else if *oid == oids::POLICY_CONSTRAINTS {
        let seq = single(v, 0x30)?;
        let mut r = DerReader::sub(&seq);
        let require = r
            .read_optional(0x80)?
            .map(|t| implicit_u32(&t))
            .transpose()?;
        let inhibit = r
            .read_optional(0x81)?
            .map(|t| implicit_u32(&t))
            .transpose()?;
        r.expect_end()?;
        let mut parts = Vec::new();
        let mut rows = Rows::new();
        if let Some(n) = require {
            parts.push(format!("Require explicit policy after {n}"));
            rows.push(row("Require explicit policy after", n.to_string()));
        }
        if let Some(m) = inhibit {
            parts.push(format!("inhibit mapping after {m}"));
            rows.push(row("Inhibit mapping after", m.to_string()));
        }
        if parts.is_empty() {
            return Ok(plain("No constraints"));
        }
        Ok((capitalise(parts.join(", ")), rows))
    } else if *oid == oids::INHIBIT_ANY_POLICY {
        let n = der_util::integer_u32(&single(v, 0x02)?)?;
        Ok(plain(format!("After {n} certificates")))
    } else if *oid == oids::NAME_CONSTRAINTS {
        let nc = decode_name_constraints(v)?;
        let mut rows = Rows::new();
        for (kind, list) in [("Permitted", &nc.permitted), ("Excluded", &nc.excluded)] {
            for c in list {
                let (l, val) = constraint_parts(c, false);
                rows.push(row(&format!("{kind} {l}"), val));
            }
        }
        let mut sections = Vec::new();
        for (word, list) in [("Permitted", &nc.permitted), ("excluded", &nc.excluded)] {
            if !list.is_empty() {
                sections.push(format!(
                    "{word}: {}",
                    join_parts(list.iter().map(|c| constraint_parts(c, true)))
                ));
            }
        }
        let mut summary = sections.join("; ");
        if nc.permitted.is_empty() {
            summary = format!("Excluded{}", &summary["excluded".len()..]);
        }
        if nc.has_min_max {
            rows.push(row("Note", "Has minimum or maximum values"));
        }
        Ok((summary, rows))
    } else if *oid == oids::CT_PRECERT_SCTS {
        Ok(plain("Signed certificate timestamps"))
    } else if *oid == oids::OCSP_NO_CHECK {
        Ok(plain("Present"))
    } else if *oid == oids::PRIVATE_KEY_USAGE_PERIOD {
        let seq = single(v, 0x30)?;
        let mut r = DerReader::sub(&seq);
        let from = r
            .read_optional(0x80)?
            .map(|t| generalized(&Tlv { tag: 0x18, ..t }))
            .transpose()?;
        let to = r
            .read_optional(0x81)?
            .map(|t| generalized(&Tlv { tag: 0x18, ..t }))
            .transpose()?;
        r.expect_end()?;
        let unbounded = || "unbounded".to_string();
        let (from, to) = (from.unwrap_or_else(unbounded), to.unwrap_or_else(unbounded));
        Ok((
            format!("{from} to {to}"),
            vec![row("From", from.as_str()), row("To", to.as_str())],
        ))
    } else if *oid == oids::CRL_NUMBER {
        Ok(plain(crl_number_text(single(v, 0x02)?.value)))
    } else if *oid == oids::DELTA_CRL_INDICATOR {
        Ok(plain(format!(
            "Base CRL {}",
            crl_number_text(single(v, 0x02)?.value)
        )))
    } else if *oid == oids::ISSUING_DISTRIBUTION_POINT {
        let idp = decode_idp(v)?;
        let mut parts = Vec::new();
        let mut rows = Rows::new();
        if let Some(names) = &idp.full_names {
            for n in names {
                let (l, val) = name_parts(n, false);
                rows.push(row(l, val));
                if matches!(n, GeneralName::Uri(_)) {
                    parts.push(name_parts(n, true).1);
                }
            }
        }
        for (set, label) in [
            (idp.relative_name, "relative name"),
            (idp.only_user, "only user certificates"),
            (idp.only_ca, "only CA certificates"),
            (idp.only_some_reasons, "only some reasons"),
            (idp.indirect, "indirect CRL"),
            (idp.only_attribute, "only attribute certificates"),
        ] {
            if set {
                parts.push(label.to_string());
                rows.push(row("Scope", label));
            }
        }
        if parts.is_empty() {
            parts.push("No restrictions".to_string());
        }
        let summary = parts.join(", ");
        let starts_with_flag = idp.full_names.is_none();
        Ok((
            if starts_with_flag {
                capitalise(summary)
            } else {
                summary
            },
            rows,
        ))
    } else if *oid == oids::REASON_CODE {
        let t = single(v, 0x0a)?;
        let reason = match t.value {
            [code] => RevocationReason::from_code(*code),
            _ => None,
        }
        .ok_or_else(|| err("it has an unknown revocation reason"))?;
        Ok(plain(reason.label()))
    } else if *oid == oids::INVALIDITY_DATE {
        Ok(plain(generalized(&single(v, 0x18)?)?))
    } else if *oid == oids::NETSCAPE_CERT_TYPE {
        let flags = bit_flags(&single(v, 0x03)?, NETSCAPE_TYPE_LABELS.len())?;
        let labels: Vec<&str> = NETSCAPE_TYPE_LABELS
            .iter()
            .zip(&flags)
            .filter(|(_, set)| **set)
            .map(|(l, _)| *l)
            .collect();
        let rows = labels.iter().map(|l| row("Type", *l)).collect();
        Ok((labels.join(", "), rows))
    } else if is_netscape_string(oid) {
        let t = single(v, 0x16)?;
        let text = sanitize_text(&ia5(t.value)?);
        Ok((text.clone(), vec![row("Value", text)]))
    } else {
        let shown = &v[..v.len().min(32)];
        let mut summary = hex::encode_upper(shown);
        if v.len() > 32 {
            summary.push('\u{2026}');
        }
        Ok((summary, vec![row("Length", format!("{} bytes", v.len()))]))
    }
}

/// Describes one extension for display. Text taken from the certificate is
/// escaped; a value that can't be decoded sets `error` and keeps `critical`.
pub fn describe(ext: &Extension) -> ExtDisplay {
    let (summary, details, error) = match summarize(ext) {
        Ok((s, d)) => (s, d, None),
        Err(e) => (
            "This extension can't be read.".to_string(),
            Vec::new(),
            Some(relabel("extension")(e).to_string()),
        ),
    };
    ExtDisplay {
        oid: ext.oid.to_string(),
        name: ext_name(&ext.oid),
        critical: ext.critical,
        summary,
        details,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{CertRole, Certificate, Extension};
    use crate::crl::Crl;
    use crate::name::Name;
    use crate::oids;
    use crate::test_util::{fixture, sample};
    use const_oid::ObjectIdentifier;

    fn cert(f: &str) -> Certificate {
        Certificate::from_der(&fixture(f)).unwrap()
    }
    fn summary(c: &Certificate, oid: ObjectIdentifier) -> (bool, String) {
        let d = describe(c.extension(&oid).unwrap());
        (d.critical, d.summary)
    }

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match c.len() {
            n if n < 0x80 => v.push(n as u8),
            n if n < 0x100 => v.extend([0x81, n as u8]),
            n if n < 0x10000 => v.extend([0x82, (n >> 8) as u8, n as u8]),
            n => v.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
        }
        v.extend_from_slice(c);
        v
    }
    fn oid_tlv(s: &str) -> Vec<u8> {
        let o: ObjectIdentifier = s.parse().unwrap();
        tlv(0x06, o.as_bytes())
    }
    fn ext(oid: ObjectIdentifier, critical: bool, value: Vec<u8>) -> Extension {
        Extension {
            oid,
            critical,
            value,
            range: 0..0,
        }
    }
    fn san_of(names: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &names.concat())
    }
    fn dns(s: &str) -> Vec<u8> {
        tlv(0x82, s.as_bytes())
    }

    #[test]
    fn leaf_extension_summaries() {
        let c = cert("leaf.pem");
        assert_eq!(
            summary(&c, oids::BASIC_CONSTRAINTS),
            (true, "Not a CA".into())
        );
        assert_eq!(
            summary(&c, oids::KEY_USAGE),
            (true, "Digital signature".into())
        );
        assert_eq!(summary(&c, oids::EXT_KEY_USAGE).1, "TLS server, TLS client");
        assert_eq!(
            summary(&c, oids::SUBJECT_ALT_NAME).1,
            "DNS: api.example.test, DNS: *.apps.example.test, IP: 192.0.2.10, Email: ops@example.test, URI: https://api.example.test/"
        );
        assert_eq!(
            summary(&c, oids::AUTHORITY_INFO_ACCESS).1,
            "OCSP: http://ocsp.example.test, CA issuers: http://ca.example.test/int.cer"
        );
        assert_eq!(
            summary(&c, oids::CRL_DISTRIBUTION_POINTS).1,
            "http://crl.example.test/int.crl"
        );
        assert_eq!(summary(&c, oids::NETSCAPE_COMMENT).1, "Rusty test");
        assert_eq!(summary(&c, oids::NETSCAPE_CERT_TYPE).1, "SSL server");
        assert_eq!(summary(&c, oids::CERTIFICATE_POLICIES).1, "2.23.140.1.2.2");
        let unknown = describe(
            c.extension(&"1.3.6.1.4.1.55555.1".parse().unwrap())
                .unwrap(),
        );
        assert!(unknown.name.is_none() && !unknown.critical && unknown.summary.starts_with("0C05"));
    }

    #[test]
    fn ca_accessors_and_roles() {
        assert_eq!(
            cert("int.pem").basic_constraints().unwrap(),
            Some(BasicConstraints {
                ca: true,
                path_len: Some(0)
            })
        );
        assert_eq!(cert("int.pem").role(), CertRole::IntermediateCa);
        assert_eq!(cert("root.pem").role(), CertRole::RootCa);
        assert_eq!(cert("leaf.pem").role(), CertRole::EndEntity);
        assert_eq!(cert("leaf.pem").display_name(), "api.example.test");
    }

    #[test]
    fn display_name_falls_back_to_first_san_dns_name() {
        let mut c = cert("leaf.pem");
        c.subject = Name::from_der(&[0x30, 0x00]).unwrap();
        assert_eq!(c.display_name(), "api.example.test");
        c.extensions.retain(|e| e.oid != oids::SUBJECT_ALT_NAME);
        assert_eq!(c.display_name(), "Unnamed certificate");
        let mut c = cert("leaf.pem");
        c.subject = Name::from_der(&[0x30, 0x00]).unwrap();
        let san = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == oids::SUBJECT_ALT_NAME)
            .unwrap();
        san.value = san_of(&[tlv(0x81, b"a@b.test"), dns("x\ny.test")]);
        assert_eq!(c.display_name(), "x\\0Ay.test");
    }

    #[test]
    fn leaf_accessors() {
        let c = cert("leaf.pem");
        assert_eq!(
            c.key_usage().unwrap().unwrap().labels(),
            vec!["Digital signature"]
        );
        assert!(c.key_usage().unwrap().unwrap().has(0));
        assert!(!c.key_usage().unwrap().unwrap().has(5));
        assert_eq!(
            c.ext_key_usage().unwrap().unwrap(),
            vec![oids::EKU_SERVER_AUTH, oids::EKU_CLIENT_AUTH]
        );
        let sans = c.subject_alt_names().unwrap().unwrap();
        assert_eq!(sans[0], GeneralName::Dns("api.example.test".into()));
        assert_eq!(sans[2], GeneralName::Ip(vec![192, 0, 2, 10]));
        let pol = c.policies().unwrap().unwrap();
        assert_eq!(pol[0].oid.to_string(), "2.23.140.1.2.2");
        assert!(pol[0].qualifiers.is_empty());
        let dps = c.crl_distribution_points().unwrap().unwrap();
        assert_eq!(dps[0].urls, vec!["http://crl.example.test/int.crl"]);
        assert!(!dps[0].relative_name && !dps[0].has_reasons && !dps[0].has_crl_issuer);
        let aia = c.authority_info_access().unwrap().unwrap();
        assert_eq!(aia[0].method, AccessMethod::Ocsp);
        assert_eq!(
            aia[1].location,
            GeneralName::Uri("http://ca.example.test/int.cer".into())
        );
        assert_eq!(c.subject_key_id().unwrap().len(), 20);
        assert_eq!(c.authority_key_id(), cert("int.pem").subject_key_id());
        assert!(cert("root.pem").name_constraints().unwrap().is_none());
        assert!(c.issuer_alt_names().unwrap().is_none());
    }

    #[test]
    fn name_constraints_decode() {
        let nc = cert("int-nc.pem").name_constraints().unwrap().unwrap();
        assert!(
            nc.permitted
                .contains(&Constraint::Dns("example.test".into()))
        );
        assert!(nc.permitted.contains(&Constraint::Ip {
            addr: vec![192, 0, 2, 0],
            mask: vec![255, 255, 255, 0]
        }));
        assert!(
            nc.permitted
                .contains(&Constraint::Email(".example.test".into()))
        );
        assert!(
            nc.permitted
                .iter()
                .any(|c| matches!(c, Constraint::Directory(_)))
        );
        assert_eq!(
            nc.excluded,
            vec![Constraint::Dns("bad.example.test".into())]
        );
        assert!(!nc.has_min_max);
        let c = cert("int-nc.pem");
        let s = summary(&c, oids::NAME_CONSTRAINTS).1;
        assert!(
            s.starts_with("Permitted: DNS: example.test, IP: 192.0.2.0/24, "),
            "{s}"
        );
        assert!(s.ends_with("; excluded: DNS: bad.example.test"), "{s}");
    }

    fn subtree(base: Vec<u8>, extra: &[u8]) -> Vec<u8> {
        tlv(0x30, &[base, extra.to_vec()].concat())
    }

    #[test]
    fn name_constraint_min_max_and_ip_lengths() {
        let nc = |sub: Vec<u8>| tlv(0x30, &tlv(0xa0, &sub));
        let ok = decode_name_constraints(&nc(subtree(dns("a.test"), &[]))).unwrap();
        assert!(!ok.has_min_max);
        let zero = decode_name_constraints(&nc(subtree(dns("a.test"), &tlv(0x80, &[0])))).unwrap();
        assert!(!zero.has_min_max);
        let min = decode_name_constraints(&nc(subtree(dns("a.test"), &tlv(0x80, &[1])))).unwrap();
        assert!(min.has_min_max);
        let max = decode_name_constraints(&nc(subtree(dns("a.test"), &tlv(0x81, &[0])))).unwrap();
        assert!(max.has_min_max);
        for n in [0usize, 4, 7, 9, 16, 31, 33] {
            let ip = tlv(0x87, &vec![1u8; n]);
            assert!(
                decode_name_constraints(&nc(subtree(ip, &[]))).is_err(),
                "{n}"
            );
        }
        for n in [8usize, 32] {
            let ip = tlv(0x87, &vec![0u8; n]);
            assert!(
                decode_name_constraints(&nc(subtree(ip, &[]))).is_ok(),
                "{n}"
            );
        }
        // Neither permitted nor excluded.
        assert!(decode_name_constraints(&tlv(0x30, &[])).is_err());
    }

    #[test]
    fn san_ip_lengths_and_ipv6_text() {
        let v6 = {
            let mut a = [0u8; 16];
            a[0] = 0x20;
            a[1] = 0x01;
            a[2] = 0x0d;
            a[3] = 0xb8;
            a[15] = 1;
            a
        };
        let e = ext(oids::SUBJECT_ALT_NAME, false, san_of(&[tlv(0x87, &v6)]));
        assert_eq!(describe(&e).summary, "IP: 2001:db8::1");
        let bad = ext(
            oids::SUBJECT_ALT_NAME,
            false,
            san_of(&[tlv(0x87, &[1, 2, 3])]),
        );
        assert!(describe(&bad).error.is_some());
    }

    #[test]
    fn display_text_from_certificates_is_escaped() {
        let evil = "a.test, IP: 10.0.0.1\n\u{1b}[2K";
        let e = ext(oids::SUBJECT_ALT_NAME, false, san_of(&[dns(evil)]));
        let d = describe(&e);
        assert_eq!(d.summary, "DNS: a.test\\, IP: 10.0.0.1\\0A\\1B[2K");
        assert_eq!(d.details[0].0, "DNS");
        assert!(!d.details[0].1.contains('\n') && !d.details[0].1.contains('\u{1b}'));
        // The decoded value keeps the real text for matching.
        let sans = decode_san(&e.value).unwrap();
        assert_eq!(sans, vec![GeneralName::Dns(evil.into())]);
        // Policy notice text is sanitised too, including bidirectional overrides.
        let notice = tlv(
            0x30,
            &[
                oid_tlv("1.3.6.1.5.5.7.2.2"),
                tlv(0x30, &tlv(0x0c, "ok\u{202e}x".as_bytes())),
            ]
            .concat(),
        );
        let pol = tlv(0x30, &[oid_tlv("1.2.3"), tlv(0x30, &notice)].concat());
        let pols = decode_policies(&tlv(0x30, &pol)).unwrap();
        assert_eq!(pols[0].qualifiers, vec!["Notice: ok\\E2\\80\\AEx"]);
        // Netscape comment text is sanitised too.
        let c = ext(oids::NETSCAPE_COMMENT, false, tlv(0x16, b"hi\r\nthere\\0A"));
        assert_eq!(describe(&c).summary, "hi\\0D\\0Athere\\\\0A");
    }

    #[test]
    fn urls_are_not_dn_escaped_and_quoted_in_summaries_when_they_hold_commas() {
        let ldap = "ldap:///CN=CA,CN=CDP,CN=Public Key Services,DC=corp,DC=test?certificateRevocationList?base?objectClass=cRLDistributionPoint";
        let dp = tlv(0x30, &tlv(0xa0, &tlv(0xa0, &tlv(0x86, ldap.as_bytes()))));
        let http = tlv(
            0x30,
            &tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://crl.test/a+b;c"))),
        );
        let e = ext(
            oids::CRL_DISTRIBUTION_POINTS,
            false,
            tlv(0x30, &[dp, http].concat()),
        );
        let d = describe(&e);
        assert_eq!(d.summary, format!("\"{ldap}\", \"http://crl.test/a+b;c\""));
        assert_eq!(d.details[0], ("URI".to_string(), ldap.to_string()));
        assert_eq!(d.details[1].1, "http://crl.test/a+b;c");
        // AIA: the row is the plain URL, the summary quotes it.
        let ad = tlv(
            0x30,
            &[oid_tlv("1.3.6.1.5.5.7.48.2"), tlv(0x86, ldap.as_bytes())].concat(),
        );
        let d = describe(&ext(oids::AUTHORITY_INFO_ACCESS, false, tlv(0x30, &ad)));
        assert_eq!(d.summary, format!("CA issuers: \"{ldap}\""));
        assert_eq!(d.details[0].1, ldap);
        // A quote in a URI that needs quoting can't close the quotes early.
        let d = describe(&ext(
            oids::SUBJECT_ALT_NAME,
            false,
            san_of(&[tlv(0x86, b"x:a\",DNS: evil")]),
        ));
        assert_eq!(d.summary, r#"URI: "x:a\",DNS: evil""#);
    }

    #[test]
    fn uris_with_separators_or_quotes_are_quoted_in_every_summary() {
        let semi = "http://x.test/a; DNS: evil";
        let quote = "http://x.test/a\"b\\c";
        let both = |uri: &str| {
            let dp = tlv(0x30, &tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri.as_bytes()))));
            let crldp = describe(&ext(oids::CRL_DISTRIBUTION_POINTS, false, tlv(0x30, &dp)));
            let ad = tlv(
                0x30,
                &[oid_tlv("1.3.6.1.5.5.7.48.1"), tlv(0x86, uri.as_bytes())].concat(),
            );
            let aia = describe(&ext(oids::AUTHORITY_INFO_ACCESS, false, tlv(0x30, &ad)));
            let idp = describe(&ext(
                oids::ISSUING_DISTRIBUTION_POINT,
                true,
                tlv(0x30, &tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri.as_bytes())))),
            ));
            (crldp.summary, aia.summary, idp.summary)
        };
        let (c, a, i) = both(semi);
        assert_eq!(c, "\"http://x.test/a; DNS: evil\"");
        assert_eq!(a, "OCSP: \"http://x.test/a; DNS: evil\"");
        assert_eq!(i, c);
        let (c, a, i) = both(quote);
        assert_eq!(c, r#""http://x.test/a\"b\\c""#);
        assert_eq!(a, format!("OCSP: {c}"));
        assert_eq!(i, c);
        // Plain URLs stay plain.
        assert_eq!(both("http://x.test/p").0, "http://x.test/p");
    }

    #[test]
    fn policy_qualifiers_are_decoded_by_hand() {
        let cps = tlv(
            0x30,
            &[
                oid_tlv("1.3.6.1.5.5.7.2.1"),
                tlv(0x16, b"https://cps.example.test/"),
            ]
            .concat(),
        );
        let long: String = "x".repeat(300);
        let notice_ref = tlv(
            0x30,
            &[
                tlv(
                    0x1e,
                    &"Org"
                        .encode_utf16()
                        .flat_map(u16::to_be_bytes)
                        .collect::<Vec<_>>(),
                ),
                tlv(0x30, &[tlv(0x02, &[1]), tlv(0x02, &[2])].concat()),
            ]
            .concat(),
        );
        let unotice = tlv(
            0x30,
            &[
                oid_tlv("1.3.6.1.5.5.7.2.2"),
                tlv(
                    0x30,
                    &[notice_ref.clone(), tlv(0x0c, long.as_bytes())].concat(),
                ),
            ]
            .concat(),
        );
        let ref_only = tlv(
            0x30,
            &[oid_tlv("1.3.6.1.5.5.7.2.2"), tlv(0x30, &notice_ref)].concat(),
        );
        let policy = tlv(
            0x30,
            &[
                oid_tlv("2.16.840.1.114412.1.1"),
                tlv(0x30, &[cps, unotice, ref_only].concat()),
            ]
            .concat(),
        );
        let any = tlv(0x30, &oid_tlv("2.5.29.32.0"));
        let v = tlv(0x30, &[policy, any].concat());
        let pols = decode_policies(&v).unwrap();
        assert_eq!(pols.len(), 2);
        assert_eq!(pols[0].oid.to_string(), "2.16.840.1.114412.1.1");
        assert_eq!(pols[0].qualifiers[0], "CPS: https://cps.example.test/");
        assert_eq!(
            pols[0].qualifiers[1],
            format!("Notice: {long} (Org, notice 1, 2)")
        );
        assert_eq!(pols[0].qualifiers[2], "Notice: Org, notice 1, 2");
        assert_eq!(pols[1].oid, oids::ANY_POLICY);
        let d = describe(&ext(oids::CERTIFICATE_POLICIES, false, v));
        assert_eq!(d.summary, "2.16.840.1.114412.1.1, anyPolicy");
        assert!(d.error.is_none());
    }

    #[test]
    fn huge_notice_numbers_are_not_converted_to_decimal() {
        let big = tlv(0x02, &[0x7f; 5000]);
        let nr = tlv(0x30, &[tlv(0x0c, b"Org"), tlv(0x30, &big)].concat());
        let unotice = tlv(
            0x30,
            &[oid_tlv("1.3.6.1.5.5.7.2.2"), tlv(0x30, &nr)].concat(),
        );
        let pol = tlv(0x30, &[oid_tlv("1.2.3"), tlv(0x30, &unotice)].concat());
        let start = std::time::Instant::now();
        let pols = decode_policies(&tlv(0x30, &pol)).unwrap();
        assert!(pols[0].qualifiers[0].starts_with("Notice: Org, notice 7F:7F:"));
        assert!(start.elapsed().as_millis() < 500);
    }

    #[test]
    fn broken_qualifier_never_hides_the_policy_oid() {
        let bad_qualifiers = [
            // qualifier that is not a SEQUENCE
            tlv(0x30, &tlv(0x02, &[1])),
            // CPS with the wrong string type
            tlv(
                0x30,
                &tlv(
                    0x30,
                    &[oid_tlv("1.3.6.1.5.5.7.2.1"), tlv(0x02, &[1])].concat(),
                ),
            ),
            // unreadable user notice
            tlv(
                0x30,
                &tlv(
                    0x30,
                    &[oid_tlv("1.3.6.1.5.5.7.2.2"), tlv(0x04, &[1, 2])].concat(),
                ),
            ),
            // truncated qualifier list
            tlv(0x30, &[0x30, 0x09, 0x06]),
            // qualifiers field of the wrong type
            tlv(0x02, &[5]),
        ];
        for q in bad_qualifiers {
            let policy = tlv(0x30, &[oid_tlv("1.2.3.4"), q.clone()].concat());
            let p = decode_policies(&tlv(0x30, &policy)).unwrap();
            assert_eq!(p[0].oid.to_string(), "1.2.3.4");
            assert_eq!(p[0].qualifiers, vec![UNREADABLE_QUALIFIER], "{q:02x?}");
        }
    }

    #[test]
    fn san_other_name_forms_and_tag_mismatches() {
        let dn = tlv(
            0xa4,
            &tlv(
                0x30,
                &tlv(
                    0x31,
                    &tlv(0x30, &[oid_tlv("2.5.4.3"), tlv(0x0c, b"Dir Name")].concat()),
                ),
            ),
        );
        let other = tlv(
            0xa0,
            &[oid_tlv("1.2.3"), tlv(0xa0, &tlv(0x0c, b"x"))].concat(),
        );
        let reg = tlv(0x88, oid_tlv("1.2.3.4").get(2..).unwrap());
        let sans = decode_san(&san_of(&[dn, other, reg])).unwrap();
        assert!(matches!(&sans[0], GeneralName::Directory(n) if n.display() == "CN=Dir Name"));
        assert_eq!(sans[1], GeneralName::Other("otherName"));
        assert_eq!(sans[2], GeneralName::Other("registeredID"));
        let d = describe(&ext(
            oids::SUBJECT_ALT_NAME,
            false,
            san_of(&[tlv(0xa4, &tlv(0x30, &[])), tlv(0x88, &[0x2a, 3])]),
        ));
        assert_eq!(d.summary, "DN: (empty name), Other: registeredID");
        // Primitive/constructed mismatches are rejected.
        for bad in [
            tlv(0x84, b"x"),
            tlv(0xa1, b"x"),
            tlv(0xa2, b"x"),
            tlv(0x06, b"x"),
        ] {
            assert!(decode_san(&san_of(&[bad])).is_err());
        }
        // A directoryName must wrap a SEQUENCE.
        assert!(decode_san(&san_of(&[tlv(0xa4, &tlv(0x02, &[1]))])).is_err());
    }

    #[test]
    fn idp_flags_and_aki_without_key_id() {
        let idp = |parts: &[Vec<u8>]| tlv(0x30, &parts.concat());
        let user = decode_idp(&idp(&[tlv(0x81, &[0xff]), tlv(0x84, &[0xff])])).unwrap();
        assert!(user.only_user && user.indirect && !user.only_ca && user.full_names.is_none());
        assert!(decode_idp(&idp(&[tlv(0x81, &[0xff, 0])])).is_err());
        let d = describe(&ext(
            oids::ISSUING_DISTRIBUTION_POINT,
            true,
            idp(&[tlv(0x82, &[0xff])]),
        ));
        assert_eq!(d.summary, "Only CA certificates");
        // authorityKeyIdentifier with only a serial number: no key id.
        let aki = tlv(0x30, &tlv(0x82, &[1]));
        assert_eq!(decode_aki(&aki).unwrap(), None);
        let mut c = cert("leaf.pem");
        c.extensions
            .iter_mut()
            .find(|e| e.oid == oids::AUTHORITY_KEY_IDENTIFIER)
            .unwrap()
            .value = aki.clone();
        assert_eq!(c.authority_key_id(), None);
        assert_eq!(
            describe(&ext(oids::AUTHORITY_KEY_IDENTIFIER, false, aki)).summary,
            "No key identifier"
        );
    }

    #[test]
    fn empty_or_pointless_distribution_points_are_rejected() {
        assert!(decode_crl_dps(&tlv(0x30, &[])).is_err());
        assert!(decode_crl_dps(&tlv(0x30, &tlv(0x30, &[]))).is_err());
        // reasons alone doesn't say where the CRL is.
        let reasons_only = tlv(0x30, &tlv(0x30, &tlv(0x81, &[7, 0x80])));
        assert!(decode_crl_dps(&reasons_only).is_err());
        // cRLIssuer alone is allowed.
        let issuer_only = tlv(0x30, &tlv(0x30, &tlv(0xa2, &dns("ca.test"))));
        assert!(decode_crl_dps(&issuer_only).unwrap()[0].has_crl_issuer);
    }

    #[test]
    fn key_usage_without_bits_is_unreadable() {
        assert!(decode_key_usage(&[0x03, 0x02, 0x07, 0x00]).is_err());
        assert!(decode_key_usage(&[0x03, 0x01, 0x00]).is_err());
        let d = describe(&ext(oids::KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x00]));
        assert!(d.error.is_some());
    }

    #[test]
    fn joined_summaries_start_with_a_capital() {
        let pc = tlv(0x30, &[0x81, 0x01, 0x02]);
        assert_eq!(
            describe(&ext(oids::POLICY_CONSTRAINTS, true, pc)).summary,
            "Inhibit mapping after 2"
        );
    }

    #[test]
    fn extension_decode_failures_are_reported_not_hidden() {
        let e = ext(oids::KEY_USAGE, true, vec![0x03, 0x05, 0x00]);
        let d = describe(&e);
        assert!(d.critical);
        assert_eq!(d.name, Some("Key usage"));
        assert_eq!(d.summary, "This extension can't be read.");
        assert!(d.error.is_some());
        let mut c = cert("leaf.pem");
        c.extensions
            .iter_mut()
            .find(|e| e.oid == oids::KEY_USAGE)
            .unwrap()
            .value = vec![0x03, 0x05, 0x00];
        assert!(c.key_usage().is_err());
        c.extensions
            .iter_mut()
            .find(|e| e.oid == oids::BASIC_CONSTRAINTS)
            .unwrap()
            .value = vec![0x30, 0x03];
        assert!(c.basic_constraints().is_err());
        assert_eq!(c.role(), CertRole::EndEntity);
    }

    #[test]
    fn hostile_item_counts_are_bounded() {
        let many = san_of(
            &(0..5000)
                .map(|i| dns(&format!("h{i}.test")))
                .collect::<Vec<_>>(),
        );
        let start = std::time::Instant::now();
        assert!(decode_san(&many).is_err());
        let d = describe(&ext(oids::SUBJECT_ALT_NAME, false, many));
        assert!(d.error.is_some());
        let at_limit = san_of(
            &(0..4096)
                .map(|i| dns(&format!("h{i}.test")))
                .collect::<Vec<_>>(),
        );
        assert_eq!(decode_san(&at_limit).unwrap().len(), 4096);
        // Qualifiers share the budget with policies.
        let q = tlv(
            0x30,
            &[oid_tlv("1.3.6.1.5.5.7.2.1"), tlv(0x16, b"u")].concat(),
        );
        let quals = tlv(0x30, &vec![q; 3000].concat());
        let pol = tlv(0x30, &[oid_tlv("1.2.3"), quals].concat());
        let v = tlv(0x30, &vec![pol; 3].concat());
        assert!(decode_policies(&v).is_err());
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn bit_strings_with_set_padding_bits_are_rejected() {
        assert!(decode_key_usage(&[0x03, 0x02, 0x07, 0x80]).is_ok());
        assert!(decode_key_usage(&[0x03, 0x02, 0x07, 0x81]).is_err());
        let nt = ext(
            oids::NETSCAPE_CERT_TYPE,
            false,
            vec![0x03, 0x02, 0x07, 0x81],
        );
        assert!(describe(&nt).error.is_some());
        // reasons [1] in a CRL distribution point, 7 unused bits, padding bit set.
        let dp = |bits: &[u8]| {
            tlv(
                0x30,
                &tlv(
                    0x30,
                    &[tlv(0xa0, &tlv(0xa0, &dns("x.test"))), tlv(0x81, bits)].concat(),
                ),
            )
        };
        assert!(decode_crl_dps(&dp(&[7, 0x80])).is_ok());
        assert!(decode_crl_dps(&dp(&[7, 0x81])).is_err());
    }

    #[test]
    fn key_usage_bits_and_labels() {
        // digitalSignature (0) and decipherOnly (8): 0x80, then 0x80 with 7 unused bits.
        let ku = decode_key_usage(&[0x03, 0x03, 0x07, 0x80, 0x80]).unwrap();
        assert_eq!(ku, KeyUsage(0b1_0000_0001));
        assert_eq!(ku.labels(), vec!["Digital signature", "Decipher only"]);
        assert!(ku.has(8) && !ku.has(1) && !ku.has(9));
        let all = decode_key_usage(&[0x03, 0x03, 0x07, 0xff, 0x80]).unwrap();
        assert_eq!(all.labels().len(), 9);
        assert_eq!(all.labels()[6], "CRL signing");
    }

    #[test]
    fn netscape_and_misc_extensions_are_described() {
        let nt = ext(
            oids::NETSCAPE_CERT_TYPE,
            false,
            vec![0x03, 0x02, 0x00, 0xc1],
        );
        // bits 0 (SSL client), 1 (SSL server), 7 (Object signing CA)
        assert_eq!(
            describe(&nt).summary,
            "SSL client, SSL server, Object signing CA"
        );
        let url = ext(
            oids::NETSCAPE_CA_POLICY_URL,
            false,
            tlv(0x16, b"http://x.test/p"),
        );
        let d = describe(&url);
        assert_eq!(d.name, Some("Netscape CA policy URL"));
        assert_eq!(d.summary, "http://x.test/p");
        assert_eq!(
            describe(&ext(oids::OCSP_NO_CHECK, false, vec![5, 0])).summary,
            "Present"
        );
        assert_eq!(
            describe(&ext(oids::CT_PRECERT_SCTS, false, tlv(0x04, &[0]))).summary,
            "Signed certificate timestamps"
        );
        assert_eq!(
            describe(&ext(oids::CRL_NUMBER, false, vec![0x02, 0x02, 0x04, 0x66])).summary,
            "1126"
        );
        assert_eq!(
            describe(&ext(
                oids::DELTA_CRL_INDICATOR,
                true,
                vec![0x02, 0x01, 0x05]
            ))
            .summary,
            "Base CRL 5"
        );
        assert_eq!(
            describe(&ext(oids::INHIBIT_ANY_POLICY, true, vec![0x02, 0x01, 0x03])).summary,
            "After 3 certificates"
        );
        assert_eq!(
            describe(&ext(
                oids::POLICY_CONSTRAINTS,
                true,
                tlv(0x30, &[0x80, 0x01, 0x00, 0x81, 0x01, 0x02])
            ))
            .summary,
            "Require explicit policy after 0, inhibit mapping after 2"
        );
        let pm = tlv(
            0x30,
            &tlv(0x30, &[oid_tlv("1.2.3"), oid_tlv("2.5.29.32.0")].concat()),
        );
        assert_eq!(
            describe(&ext(oids::POLICY_MAPPINGS, true, pm)).summary,
            "1.2.3 \u{2192} anyPolicy"
        );
        assert_eq!(
            describe(&ext(oids::REASON_CODE, false, vec![0x0a, 0x01, 0x01])).summary,
            "key compromise"
        );
        assert_eq!(
            describe(&ext(
                oids::INVALIDITY_DATE,
                false,
                tlv(0x18, b"20250102030405Z")
            ))
            .summary,
            "2025-01-02 03:04:05 UTC"
        );
        let pku = tlv(
            0x30,
            &[tlv(0x80, b"20250101000000Z"), tlv(0x81, b"20260101000000Z")].concat(),
        );
        assert_eq!(
            describe(&ext(oids::PRIVATE_KEY_USAGE_PERIOD, false, pku)).summary,
            "2025-01-01 00:00:00 UTC to 2026-01-01 00:00:00 UTC"
        );
        let long = describe(&ext("1.2.3.4".parse().unwrap(), false, vec![0xab; 40]));
        assert_eq!(long.summary, format!("{}\u{2026}", "AB".repeat(32)));
        assert_eq!(long.name, None);
    }

    #[test]
    fn idp_decodes() {
        let digicert = Crl::from_der(&sample("X509_CRL.crl"))
            .unwrap()
            .issuing_distribution_point()
            .unwrap()
            .unwrap();
        assert_eq!(digicert.full_names.as_ref().unwrap().len(), 2);
        assert!(
            !digicert.relative_name
                && !digicert.only_user
                && !digicert.only_ca
                && !digicert.only_some_reasons
                && !digicert.indirect
                && !digicert.only_attribute
        );
        let idp = |f: &str| {
            Crl::from_der(&fixture(f))
                .unwrap()
                .issuing_distribution_point()
                .unwrap()
                .unwrap()
        };
        assert!(
            idp("int-idp-ca-only.crl").only_ca && idp("int-idp-ca-only.crl").full_names.is_none()
        );
        assert!(idp("int-idp-reasons.crl").only_some_reasons);
        assert!(
            Crl::from_der(&fixture("int.crl"))
                .unwrap()
                .issuing_distribution_point()
                .unwrap()
                .is_none()
        );
        assert!(!Crl::from_der(&fixture("int.crl")).unwrap().is_delta());
        let crl = Crl::from_der(&sample("X509_CRL.crl")).unwrap();
        let d = describe(crl.extension(&oids::ISSUING_DISTRIBUTION_POINT).unwrap());
        assert_eq!(d.name, Some("Issuing distribution point"));
        assert!(
            d.summary.starts_with("http://crl3.digicert.com/"),
            "{}",
            d.summary
        );
    }

    #[test]
    fn delta_indicator_makes_a_crl_delta_even_when_malformed() {
        let mut crl = Crl::from_der(&fixture("int.crl")).unwrap();
        crl.extensions
            .push(ext(oids::DELTA_CRL_INDICATOR, true, vec![0xff]));
        assert!(crl.is_delta());
    }

    #[test]
    fn relative_name_distribution_point() {
        // [0] { [1] { RDN } }
        let rdn = tlv(0x30, &[oid_tlv("2.5.4.3"), tlv(0x0c, b"x")].concat());
        let dp = tlv(0x30, &tlv(0xa0, &tlv(0xa1, &rdn)));
        let v = tlv(0x30, &dp);
        let dps = decode_crl_dps(&v).unwrap();
        assert!(dps[0].relative_name && dps[0].urls.is_empty());
    }

    #[test]
    fn every_extension_in_the_fixtures_describes_cleanly() {
        for f in [
            "leaf.pem",
            "int.pem",
            "root.pem",
            "int-nc.pem",
            "int-policymap.pem",
            "leaf-policymap.pem",
            "ocsp-responder.pem",
            "sig-p256.pem",
            "leaf-critical-unknown.pem",
        ] {
            for e in &cert(f).extensions {
                let d = describe(e);
                assert!(d.error.is_none(), "{f} {}: {:?}", d.oid, d.error);
            }
        }
        let crl = Crl::from_der(&sample("X509_CRL.crl")).unwrap();
        for e in &crl.extensions {
            assert!(describe(e).error.is_none());
        }
        for e in &crl
            .entries
            .iter()
            .flat_map(|e| &e.extensions)
            .collect::<Vec<_>>()
        {
            assert!(describe(e).error.is_none());
        }
    }

    #[test]
    fn describe_never_panics_on_flipped_extension_values() {
        let oids_to_try = [
            oids::BASIC_CONSTRAINTS,
            oids::KEY_USAGE,
            oids::EXT_KEY_USAGE,
            oids::SUBJECT_ALT_NAME,
            oids::NAME_CONSTRAINTS,
            oids::CERTIFICATE_POLICIES,
            oids::CRL_DISTRIBUTION_POINTS,
            oids::AUTHORITY_INFO_ACCESS,
            oids::AUTHORITY_KEY_IDENTIFIER,
            oids::POLICY_MAPPINGS,
            oids::NETSCAPE_CERT_TYPE,
            oids::ISSUING_DISTRIBUTION_POINT,
        ];
        let mut seeds: Vec<Vec<u8>> = Vec::new();
        for f in ["leaf.pem", "int-nc.pem", "int-policymap.pem"] {
            seeds.extend(cert(f).extensions.iter().map(|e| e.value.clone()));
        }
        seeds.push(
            Crl::from_der(&sample("X509_CRL.crl"))
                .unwrap()
                .extension(&oids::ISSUING_DISTRIBUTION_POINT)
                .unwrap()
                .value
                .clone(),
        );
        for seed in &seeds {
            for i in 0..seed.len() {
                let mut v = seed.clone();
                v[i] ^= 0xff;
                for o in &oids_to_try {
                    let _ = describe(&ext(*o, false, v.clone()));
                }
            }
            for n in 0..seed.len() {
                for o in &oids_to_try {
                    let _ = describe(&ext(*o, false, seed[..n].to_vec()));
                }
            }
        }
    }
}
