//! What extensions a certificate should carry, and their DER.

use super::SpecError;
use crate::{cert::Certificate, cert::Extension, der_write, key::Spki, oids};
use const_oid::ObjectIdentifier;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum BasicConstraintsSpec {
    #[default]
    Omit,
    NotCa,
    Ca {
        path_len: Option<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyUsageBit {
    DigitalSignature,
    NonRepudiation,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

impl KeyUsageBit {
    /// The RFC 5280 bit number.
    fn bit(self) -> u16 {
        match self {
            KeyUsageBit::DigitalSignature => 0,
            KeyUsageBit::NonRepudiation => 1,
            KeyUsageBit::KeyEncipherment => 2,
            KeyUsageBit::DataEncipherment => 3,
            KeyUsageBit::KeyAgreement => 4,
            KeyUsageBit::KeyCertSign => 5,
            KeyUsageBit::CrlSign => 6,
            KeyUsageBit::EncipherOnly => 7,
            KeyUsageBit::DecipherOnly => 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct PolicySpec {
    pub oid: String,
    pub cps: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExtensionSpec {
    pub basic_constraints: BasicConstraintsSpec,
    pub basic_constraints_critical: bool,
    pub key_usage: Vec<KeyUsageBit>,
    pub key_usage_critical: bool,
    /// "serverAuth", "clientAuth", "codeSigning", "emailProtection",
    /// "timeStamping", "OCSPSigning" or a dotted OID.
    pub extended_key_usage: Vec<String>,
    pub extended_key_usage_critical: bool,
    /// One GeneralName per entry; see [`parse_general_name`].
    pub subject_alt_names: Vec<String>,
    pub subject_key_id: bool,
    pub authority_key_id: bool,
    pub crl_distribution_points: Vec<String>,
    pub ocsp: Vec<String>,
    pub ca_issuers: Vec<String>,
    pub policies: Vec<PolicySpec>,
    pub permitted_subtrees: Vec<String>,
    pub excluded_subtrees: Vec<String>,
    pub name_constraints_critical: bool,
}

/// What the extensions may depend on besides the spec.
pub struct ExtContext<'a> {
    pub subject_cn: Option<String>,
    pub subject_spki: &'a Spki,
    /// `None`: the certificate is self-signed.
    pub issuer: Option<&'a Certificate>,
}

const SAN_FIELD: &str = "Subject alternative names";

fn isnt_a_name(text: &str) -> String {
    format!("\"{text}\" isn't a name. Start it with DNS:, IP:, email:, URI: or RID:.")
}

fn ascii_after<'a>(text: &'a str, prefix: &str, what: &str) -> Result<&'a str, String> {
    let rest = text[prefix.len()..].trim();
    if rest.is_empty() {
        return Err(format!("Enter {what} after {prefix}"));
    }
    Ok(rest)
}

/// One GeneralName TLV from `DNS:`, `IP:`, `email:`, `URI:` or `RID:` text.
pub fn parse_general_name(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if text.starts_with("DNS:") {
        let name = ascii_after(text, "DNS:", "a domain name")?;
        if !name.is_ascii() {
            return Err("Enter internationalised domain names in their xn-- form.".to_string());
        }
        Ok(der_write::context(2, false, name.as_bytes()))
    } else if text.starts_with("IP:") {
        let ip: IpAddr = ascii_after(text, "IP:", "an IP address")?
            .parse()
            .map_err(|_| format!("\"{}\" isn't an IPv4 or IPv6 address.", text[3..].trim()))?;
        Ok(der_write::context(7, false, &ip_octets(ip)))
    } else if text.starts_with("email:") {
        let mail = ascii_after(text, "email:", "an email address")?;
        let (user, host) = mail.split_once('@').unwrap_or(("", ""));
        if user.is_empty() || host.is_empty() || host.contains('@') || !mail.is_ascii() {
            return Err(format!(
                "\"{mail}\" isn't an email address. Use the form user@example.test with ASCII characters."
            ));
        }
        Ok(der_write::context(1, false, mail.as_bytes()))
    } else if text.starts_with("URI:") {
        let uri = ascii_after(text, "URI:", "a URI")?;
        let has_scheme = uri.split_once(':').is_some_and(|(s, _)| !s.is_empty());
        if !uri.is_ascii() || !has_scheme {
            return Err(format!(
                "\"{uri}\" isn't a URI. Use an ASCII address with a scheme, such as http://example.test/."
            ));
        }
        Ok(der_write::context(6, false, uri.as_bytes()))
    } else if text.starts_with("RID:") {
        let rid = ascii_after(text, "RID:", "an OID")?;
        let oid = ObjectIdentifier::new(rid)
            .map_err(|_| format!("\"{rid}\" isn't a dotted OID, such as 1.2.3.4."))?;
        Ok(der_write::context(8, false, oid.as_bytes()))
    } else {
        Err(isnt_a_name(text))
    }
}

fn ip_octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The mask for `/24` or `/255.255.255.0` next to an address of `len` octets.
fn ip_mask(spec: &str, len: usize) -> Result<Vec<u8>, String> {
    let bad = || format!("\"{spec}\" isn't a valid mask. Use a prefix length such as /24.");
    let mask = if spec.contains(['.', ':']) {
        let ip: IpAddr = spec.parse().map_err(|_| bad())?;
        let octets = ip_octets(ip);
        if octets.len() != len {
            return Err(bad());
        }
        octets
    } else {
        let bits: usize = spec.parse().map_err(|_| bad())?;
        if bits > len * 8 {
            return Err(bad());
        }
        (0..len)
            .map(|i| match bits.saturating_sub(i * 8) {
                0 => 0,
                n if n >= 8 => 0xFF,
                n => 0xFFu8 << (8 - n),
            })
            .collect()
    };
    // Contiguous ones followed by zeros.
    let joined = mask
        .iter()
        .fold(0u128, |acc, &b| (acc << 8) | u128::from(b));
    let ones = mask.iter().map(|b| b.count_ones()).sum::<u32>();
    let expected = if ones == 0 {
        0
    } else {
        u128::MAX << (128 - ones) >> (128 - len as u32 * 8)
    };
    if joined != expected {
        return Err(bad());
    }
    Ok(mask)
}

/// One GeneralSubtree TLV (`minimum` and `maximum` are never written).
pub fn parse_subtree(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    let base = if let Some(rest) = text.strip_prefix("IP:") {
        let (addr, mask) = rest
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("\"{text}\" needs a mask, such as IP:192.0.2.0/24."))?;
        let ip: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("\"{}\" isn't an IPv4 or IPv6 address.", addr.trim()))?;
        let mut octets = ip_octets(ip);
        let mask = ip_mask(mask.trim(), octets.len())?;
        octets.extend(mask);
        der_write::context(7, false, &octets)
    } else if text.starts_with("DNS:") || text.starts_with("email:") || text.starts_with("URI:") {
        // The same forms as a name; a leading dot or a bare domain is a constraint.
        let prefix = &text[..text.find(':').unwrap_or(0) + 1];
        let rest = ascii_after(text, prefix, "a name")?;
        if !rest.is_ascii() {
            return Err(if prefix == "DNS:" {
                "Enter internationalised domain names in their xn-- form.".to_string()
            } else {
                format!("\"{rest}\" can only use ASCII characters.")
            });
        }
        let tag = match prefix {
            "DNS:" => 2,
            "email:" => 1,
            _ => 6,
        };
        der_write::context(tag, false, rest.as_bytes())
    } else {
        return Err(format!(
            "\"{text}\" isn't a name constraint. Start it with DNS:, email:, URI: or IP:."
        ));
    };
    Ok(der_write::seq(&[&base]))
}

fn eku_oid(name: &str) -> Option<ObjectIdentifier> {
    let name = name.trim();
    let named = [
        ("serverAuth", oids::EKU_SERVER_AUTH),
        ("clientAuth", oids::EKU_CLIENT_AUTH),
        ("codeSigning", oids::EKU_CODE_SIGNING),
        ("emailProtection", oids::EKU_EMAIL_PROTECTION),
        ("timeStamping", oids::EKU_TIME_STAMPING),
        ("OCSPSigning", oids::EKU_OCSP_SIGNING),
    ];
    named
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, o)| *o)
        .or_else(|| {
            name.contains('.')
                .then(|| ObjectIdentifier::new(name).ok())
                .flatten()
        })
}

/// A URI GeneralName. One `URI:` prefix, as in the subject alternative
/// names, is allowed and dropped, so it isn't written twice.
fn uri_name(field: &'static str, uri: &str) -> Result<Vec<u8>, SpecError> {
    let uri = uri.trim();
    let uri = match uri.get(..4) {
        Some(prefix) if prefix.eq_ignore_ascii_case("URI:") => uri[4..].trim_start(),
        _ => uri,
    };
    parse_general_name(&format!("URI:{uri}")).map_err(|m| SpecError::new(field, m))
}

fn join(parts: &[Vec<u8>]) -> Vec<&[u8]> {
    parts.iter().map(Vec::as_slice).collect()
}

fn ext(oid: ObjectIdentifier, critical: bool, value: Vec<u8>) -> Extension {
    Extension {
        oid,
        critical,
        value,
        range: 0..0,
    }
}

fn subtrees(field: &'static str, entries: &[String]) -> Result<Vec<Vec<u8>>, SpecError> {
    entries
        .iter()
        .map(|e| parse_subtree(e).map_err(|m| SpecError::new(field, m)))
        .collect()
}

/// The extensions in RFC 5280 order of importance: basicConstraints, keyUsage,
/// extKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier, subjectAltName,
/// cRLDistributionPoints, authorityInfoAccess, certificatePolicies and
/// nameConstraints. Empty lists and `Omit` produce no extension.
pub fn encode_extensions(
    spec: &ExtensionSpec,
    ctx: &ExtContext,
) -> Result<Vec<Extension>, SpecError> {
    let mut out = Vec::new();

    match spec.basic_constraints {
        BasicConstraintsSpec::Omit => {}
        BasicConstraintsSpec::NotCa => out.push(ext(
            oids::BASIC_CONSTRAINTS,
            spec.basic_constraints_critical,
            der_write::seq(&[]),
        )),
        BasicConstraintsSpec::Ca { path_len } => {
            let len = path_len.map(|n| der_write::uint_u64(u64::from(n)));
            let mut parts: Vec<&[u8]> = vec![];
            let ca = der_write::boolean(true);
            parts.push(&ca);
            if let Some(len) = &len {
                parts.push(len);
            }
            out.push(ext(
                oids::BASIC_CONSTRAINTS,
                spec.basic_constraints_critical,
                der_write::seq(&parts),
            ));
        }
    }

    if !spec.key_usage.is_empty() {
        let bits = spec.key_usage.iter().fold(0u16, |m, b| m | (1 << b.bit()));
        out.push(ext(
            oids::KEY_USAGE,
            spec.key_usage_critical,
            der_write::named_bits(bits),
        ));
    }

    if !spec.extended_key_usage.is_empty() {
        let oids_der = spec
            .extended_key_usage
            .iter()
            .map(|n| {
                eku_oid(n).map(|o| der_write::oid(&o)).ok_or_else(|| {
                    SpecError::new(
                        "Extended key usage",
                        format!(
                            "\"{}\" isn't a key purpose Rusty ASN.1 knows. Use a dotted OID instead.",
                            n.trim()
                        ),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        out.push(ext(
            oids::EXT_KEY_USAGE,
            spec.extended_key_usage_critical,
            der_write::seq(&join(&oids_der)),
        ));
    }

    let own_key_id = ctx.subject_spki.key_sha1();
    if spec.subject_key_id {
        out.push(ext(
            oids::SUBJECT_KEY_IDENTIFIER,
            false,
            der_write::octet_string(&own_key_id),
        ));
    }

    if spec.authority_key_id {
        let key_id = match ctx.issuer {
            Some(issuer) => issuer
                .subject_key_id()
                .unwrap_or_else(|| issuer.spki.key_sha1().to_vec()),
            None => own_key_id.to_vec(),
        };
        out.push(ext(
            oids::AUTHORITY_KEY_IDENTIFIER,
            false,
            der_write::seq(&[&der_write::context(0, false, &key_id)]),
        ));
    }

    let names = spec
        .subject_alt_names
        .iter()
        .filter_map(|entry| {
            if entry.trim() == "DNS:copycn" {
                ctx.subject_cn.as_ref().map(|cn| format!("DNS:{cn}"))
            } else {
                Some(entry.clone())
            }
        })
        .map(|entry| parse_general_name(&entry).map_err(|m| SpecError::new(SAN_FIELD, m)))
        .collect::<Result<Vec<_>, _>>()?;
    if !names.is_empty() {
        out.push(ext(
            oids::SUBJECT_ALT_NAME,
            false,
            der_write::seq(&join(&names)),
        ));
    }

    if !spec.crl_distribution_points.is_empty() {
        let points = spec
            .crl_distribution_points
            .iter()
            .map(|uri| {
                let name = uri_name("CRL distribution points", uri)?;
                let full_name = der_write::context(0, true, &name);
                Ok(der_write::seq(&[&der_write::context(0, true, &full_name)]))
            })
            .collect::<Result<Vec<_>, SpecError>>()?;
        out.push(ext(
            oids::CRL_DISTRIBUTION_POINTS,
            false,
            der_write::seq(&join(&points)),
        ));
    }

    if !spec.ocsp.is_empty() || !spec.ca_issuers.is_empty() {
        let access = |method: &ObjectIdentifier, uris: &[String]| {
            uris.iter()
                .map(|uri| {
                    let name = uri_name("Authority information access", uri)?;
                    Ok(der_write::seq(&[&der_write::oid(method), &name]))
                })
                .collect::<Result<Vec<_>, SpecError>>()
        };
        let mut entries = access(&oids::AD_OCSP, &spec.ocsp)?;
        entries.extend(access(&oids::AD_CA_ISSUERS, &spec.ca_issuers)?);
        out.push(ext(
            oids::AUTHORITY_INFO_ACCESS,
            false,
            der_write::seq(&join(&entries)),
        ));
    }

    if !spec.policies.is_empty() {
        let policies = spec
            .policies
            .iter()
            .map(|p| {
                let oid = ObjectIdentifier::new(p.oid.trim()).map_err(|_| {
                    SpecError::new(
                        "Certificate policies",
                        format!(
                            "\"{}\" isn't a dotted OID, such as 2.5.29.32.0.",
                            p.oid.trim()
                        ),
                    )
                })?;
                let oid = der_write::oid(&oid);
                match p.cps.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
                    None => Ok(der_write::seq(&[&oid])),
                    Some(cps) if cps.is_ascii() => {
                        let qualifier = der_write::seq(&[
                            &der_write::oid(&CPS_QUALIFIER),
                            &der_write::ia5(cps),
                        ]);
                        Ok(der_write::seq(&[&oid, &der_write::seq(&[&qualifier])]))
                    }
                    Some(_) => Err(SpecError::new(
                        "Certificate policies",
                        "A policy's CPS address can only use ASCII characters.",
                    )),
                }
            })
            .collect::<Result<Vec<_>, SpecError>>()?;
        out.push(ext(
            oids::CERTIFICATE_POLICIES,
            false,
            der_write::seq(&join(&policies)),
        ));
    }

    let permitted = subtrees("Name constraints", &spec.permitted_subtrees)?;
    let excluded = subtrees("Name constraints", &spec.excluded_subtrees)?;
    if !permitted.is_empty() || !excluded.is_empty() {
        let mut parts = Vec::new();
        for (tag, list) in [(0, permitted), (1, excluded)] {
            if !list.is_empty() {
                parts.push(der_write::context(tag, true, &list.concat()));
            }
        }
        out.push(ext(
            oids::NAME_CONSTRAINTS,
            spec.name_constraints_critical,
            der_write::seq(&join(&parts)),
        ));
    }

    Ok(out)
}

/// id-qt-cps (RFC 5280 section 4.2.1.4).
const CPS_QUALIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.2.1");

/// `SEQUENCE OF Extension`; `critical` is omitted when false.
pub fn extensions_der(exts: &[Extension]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = exts
        .iter()
        .map(|e| {
            let oid = der_write::oid(&e.oid);
            let value = der_write::octet_string(&e.value);
            if e.critical {
                der_write::seq(&[&oid, &der_write::boolean(true), &value])
            } else {
                der_write::seq(&[&oid, &value])
            }
        })
        .collect();
    der_write::seq(&join(&items))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::template::builtin_templates;
    use crate::test_util::fixture;

    fn cert(name: &str) -> Certificate {
        Certificate::from_der(&fixture(name)).unwrap()
    }

    fn builtin(name: &str) -> ExtensionSpec {
        builtin_templates()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
            .extensions
    }

    fn find<'a>(exts: &'a [Extension], oid: &ObjectIdentifier) -> &'a Extension {
        exts.iter().find(|e| e.oid == *oid).unwrap()
    }

    #[test]
    fn tls_server_extension_values() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: Some("api.example.test".into()),
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let exts = encode_extensions(&builtin("TLS server"), &ctx).unwrap();
        let order: Vec<_> = exts.iter().map(|e| e.oid).collect();
        assert_eq!(
            order,
            [
                oids::BASIC_CONSTRAINTS,
                oids::KEY_USAGE,
                oids::EXT_KEY_USAGE,
                oids::SUBJECT_KEY_IDENTIFIER,
                oids::AUTHORITY_KEY_IDENTIFIER,
                oids::SUBJECT_ALT_NAME
            ]
        );
        assert_eq!(
            (exts[0].value.as_slice(), exts[0].critical),
            (&[0x30, 0x00][..], true)
        );
        assert_eq!(
            (exts[1].value.as_slice(), exts[1].critical),
            (&[0x03, 0x02, 0x03, 0xE8][..], false)
        );
        assert_eq!(
            exts[2].value,
            hex::decode("300a06082b06010505070301").unwrap()
        );
        let ski = der_write::octet_string(&leaf.spki.key_sha1());
        assert_eq!(exts[3].value, ski);
        assert_eq!(
            exts[4].value,
            der_write::seq(&[&der_write::context(0, false, &leaf.spki.key_sha1())])
        );
        assert_eq!(
            exts[5].value,
            der_write::seq(&[&der_write::context(2, false, b"api.example.test")])
        );
        assert!(exts[1..].iter().all(|e| !e.critical));
    }

    #[test]
    fn ca_template_key_usage() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let exts = encode_extensions(&builtin("CA"), &ctx).unwrap();
        let ku = find(&exts, &oids::KEY_USAGE);
        assert_eq!(
            (ku.value.as_slice(), ku.critical),
            (&[0x03, 0x02, 0x01, 0x06][..], true)
        );
        let bc = find(&exts, &oids::BASIC_CONSTRAINTS);
        assert_eq!(bc.value, [0x30, 0x03, 0x01, 0x01, 0xFF]);
        assert!(bc.critical);
    }

    /// T4-1: a `URI:` prefix typed into a URI list is dropped, never encoded
    /// as part of the address.
    #[test]
    fn uri_prefix_is_not_encoded_twice() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let spec = |uri: &str| ExtensionSpec {
            crl_distribution_points: vec![uri.into()],
            ocsp: vec![uri.into()],
            ca_issuers: vec![uri.into()],
            ..Default::default()
        };
        let plain = encode_extensions(&spec("http://x.test/a"), &ctx).unwrap();
        for typed in ["URI:http://x.test/a", " uri: http://x.test/a "] {
            let exts = encode_extensions(&spec(typed), &ctx).unwrap();
            assert_eq!(exts.len(), 2);
            for (a, b) in exts.iter().zip(&plain) {
                assert_eq!(a.value, b.value, "{typed}");
            }
        }
    }

    #[test]
    fn path_length_only_with_ca() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let spec = ExtensionSpec {
            basic_constraints: BasicConstraintsSpec::Ca { path_len: Some(2) },
            ..Default::default()
        };
        let exts = encode_extensions(&spec, &ctx).unwrap();
        assert_eq!(
            exts[0].value,
            [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x02]
        );
        assert!(!exts[0].critical);
        assert!(
            encode_extensions(&ExtensionSpec::default(), &ctx)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn aki_uses_issuer_ski() {
        let leaf = cert("leaf.pem");
        let int = cert("int.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: Some(&int),
        };
        let exts = encode_extensions(&builtin("TLS server"), &ctx).unwrap();
        assert_eq!(
            find(&exts, &oids::AUTHORITY_KEY_IDENTIFIER).value,
            der_write::seq(&[&der_write::context(
                0,
                false,
                &int.subject_key_id().unwrap()
            )])
        );
    }

    #[test]
    fn general_names() {
        assert_eq!(
            parse_general_name("IP:192.0.2.10").unwrap(),
            [0x87, 4, 192, 0, 2, 10]
        );
        let v6 = parse_general_name(" IP:2001:db8::1 ").unwrap();
        assert_eq!((v6[0], v6[1]), (0x87, 16));
        assert_eq!(parse_general_name("RID:1.2.3").unwrap(), [0x88, 2, 0x2A, 3]);
        assert_eq!(parse_general_name("email:a@example.test").unwrap()[0], 0x81);
        assert_eq!(
            parse_general_name("URI:http://example.test/").unwrap()[0],
            0x86
        );
        assert_eq!(
            parse_general_name("DNS:bücher.example").unwrap_err(),
            "Enter internationalised domain names in their xn-- form."
        );
        assert_eq!(
            parse_general_name("DNX:a").unwrap_err(),
            "\"DNX:a\" isn't a name. Start it with DNS:, IP:, email:, URI: or RID:."
        );
        assert!(parse_general_name("email:a@b@c").is_err());
        assert!(parse_general_name("URI:nocolon").is_err());
        assert!(parse_general_name("IP:300.1.1.1").is_err());
    }

    #[test]
    fn copycn_is_dropped_without_a_common_name() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let exts = encode_extensions(&builtin("TLS server"), &ctx).unwrap();
        assert!(exts.iter().all(|e| e.oid != oids::SUBJECT_ALT_NAME));

        let spec = ExtensionSpec {
            subject_alt_names: vec!["DNS:copycn".into(), "bogus".into()],
            ..Default::default()
        };
        let e = encode_extensions(&spec, &ctx).unwrap_err();
        assert_eq!(e.field, "Subject alternative names");
    }

    #[test]
    fn subtrees() {
        assert_eq!(
            parse_subtree("IP:192.0.2.0/24").unwrap(),
            hex::decode("300a8708c0000200ffffff00").unwrap()
        );
        assert_eq!(
            parse_subtree("IP:10.0.0.0/255.0.0.0").unwrap(),
            hex::decode("300a87080a000000ff000000").unwrap()
        );
        let mut want = vec![0x30, 0x0e, 0x82, 0x0c];
        want.extend(b"example.test");
        assert_eq!(parse_subtree("DNS:example.test").unwrap(), want);
        assert_eq!(parse_subtree("email:.example.test").unwrap()[2], 0x81);
        assert_eq!(parse_subtree("URI:.example.test").unwrap()[2], 0x86);
        let v6 = parse_subtree("IP:2001:db8::/32").unwrap();
        assert_eq!((v6[2], v6[3]), (0x87, 32));
        assert!(parse_subtree("IP:192.0.2.0/33").is_err());
        assert!(parse_subtree("IP:192.0.2.0/255.0.255.0").is_err());
        assert!(parse_subtree("IP:192.0.2.0").is_err());
        assert!(parse_subtree("RID:1.2").is_err());
    }

    #[test]
    fn remaining_extensions_encode_in_order() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let spec = ExtensionSpec {
            crl_distribution_points: vec!["http://crl.example.test/a.crl".into()],
            ocsp: vec!["http://ocsp.example.test".into()],
            ca_issuers: vec!["http://ca.example.test/ca.cer".into()],
            policies: vec![PolicySpec {
                oid: "2.5.29.32.0".into(),
                cps: Some("http://cps.example.test".into()),
            }],
            permitted_subtrees: vec!["DNS:example.test".into()],
            excluded_subtrees: vec!["DNS:bad.example.test".into()],
            name_constraints_critical: true,
            ..Default::default()
        };
        let exts = encode_extensions(&spec, &ctx).unwrap();
        let order: Vec<_> = exts.iter().map(|e| e.oid).collect();
        assert_eq!(
            order,
            [
                oids::CRL_DISTRIBUTION_POINTS,
                oids::AUTHORITY_INFO_ACCESS,
                oids::CERTIFICATE_POLICIES,
                oids::NAME_CONSTRAINTS
            ]
        );
        assert!(exts[3].critical);
        // The whole list parses back through the certificate reader's SEQUENCE shape.
        let der = extensions_der(&exts);
        assert_eq!(der[0], 0x30);
        let crit_pos = der.windows(3).filter(|w| w == &[0x01, 0x01, 0xFF]).count();
        assert_eq!(crit_pos, 1, "only name constraints is critical");
        // CRLDP: SEQUENCE { SEQUENCE { [0] { [0] { [6] uri } } } }
        let uri = b"http://crl.example.test/a.crl";
        let mut want = vec![
            0xA0,
            uri.len() as u8 + 4,
            0xA0,
            uri.len() as u8 + 2,
            0x86,
            uri.len() as u8,
        ];
        want.extend(uri);
        assert_eq!(exts[0].value, der_write::seq(&[&der_write::seq(&[&want])]));
    }

    #[test]
    fn extension_errors_are_explained() {
        let leaf = cert("leaf.pem");
        let ctx = ExtContext {
            subject_cn: None,
            subject_spki: &leaf.spki,
            issuer: None,
        };
        let one = |spec: ExtensionSpec| encode_extensions(&spec, &ctx).unwrap_err();
        let e = one(ExtensionSpec {
            extended_key_usage: vec!["nonsense".into()],
            ..Default::default()
        });
        assert_eq!(e.field, "Extended key usage");
        let e = one(ExtensionSpec {
            ocsp: vec!["nocolon".into()],
            ..Default::default()
        });
        assert_eq!(e.field, "Authority information access");
        let e = one(ExtensionSpec {
            policies: vec![PolicySpec {
                oid: "x".into(),
                cps: None,
            }],
            ..Default::default()
        });
        assert_eq!(e.field, "Certificate policies");
        let e = one(ExtensionSpec {
            permitted_subtrees: vec!["nope".into()],
            ..Default::default()
        });
        assert_eq!(e.field, "Name constraints");
    }
}
