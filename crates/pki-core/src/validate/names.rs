//! Name constraints and hostname matching.
//!
//! Hostnames are matched against the subject alternative names only; the
//! common name is never used.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cert::Certificate;
use crate::ext::{GeneralName, NameConstraints};
use crate::name::sanitize_text;

use super::{Check, CheckKind, Status};

/// Name constraints in force for the certificates below the CAs that set them.
///
/// Until name matching is implemented, any constraint in force makes the
/// certificates below it `Unsupported`, never a silent pass.
#[derive(Debug, Default)]
pub struct NameConstraintState {
    /// Display names of the CAs whose constraints are in force.
    constrained_by: Vec<String>,
}

impl NameConstraintState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `nc`, set by the CA called `ca_name`, for the certificates below it.
    pub fn add(&mut self, ca_name: &str, _nc: &NameConstraints) {
        self.constrained_by.push(ca_name.to_string());
    }

    /// The name-constraint check for `cert`; `None` when nothing constrains it.
    pub fn check(&self, _cert: &Certificate) -> Option<Check> {
        let ca = self.constrained_by.first()?;
        Some(Check::new(
            CheckKind::NameConstraints,
            Status::Unsupported,
            format!("{ca} sets name constraints, which Rusty ASN.1 doesn't check yet."),
        ))
    }
}

fn ip_text(ip: &[u8]) -> String {
    match ip.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(ip).expect("4 bytes")).to_string(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(ip).expect("16 bytes")).to_string(),
        _ => hex::encode_upper(ip),
    }
}

/// Checks `host` against the SAN dNSName and iPAddress entries of `cert`:
/// exact, ASCII case-insensitive DNS matches and exact IP matches.
pub fn hostname_check(cert: &Certificate, host: &str) -> Check {
    let shown = sanitize_text(host);
    let fail = |text: String| Check::new(CheckKind::Hostname, Status::Fail, text);
    let pass = |text: String| Check::new(CheckKind::Hostname, Status::Pass, text);
    let sans = match cert.subject_alt_names() {
        Ok(sans) => sans.unwrap_or_default(),
        Err(_) => {
            return fail(format!(
                "The subject alternative name extension can't be read, so {shown} can't be checked."
            ));
        }
    };
    let dns: Vec<&str> = sans
        .iter()
        .filter_map(|n| match n {
            GeneralName::Dns(d) => Some(d.as_str()),
            _ => None,
        })
        .collect();
    let ips: Vec<&[u8]> = sans
        .iter()
        .filter_map(|n| match n {
            GeneralName::Ip(ip) => Some(ip.as_slice()),
            _ => None,
        })
        .collect();
    if dns.is_empty() && ips.is_empty() {
        return fail(format!(
            "The certificate has no DNS names or IP addresses in its subject alternative names, \
             so {shown} can't match. The common name isn't used for hostname checks."
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let bytes = match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        if ips.contains(&bytes.as_slice()) {
            return pass(format!("{shown} matches an IP address in the SAN."));
        }
    } else {
        let lower = host.to_ascii_lowercase();
        let wanted = lower.strip_suffix('.').unwrap_or(&lower);
        if dns.iter().any(|d| d.to_ascii_lowercase() == wanted) {
            return pass(format!("{shown} matches a DNS name in the SAN."));
        }
    }
    let names: Vec<String> = dns
        .iter()
        .map(|d| sanitize_text(d))
        .chain(ips.iter().map(|ip| ip_text(ip)))
        .collect();
    fail(format!(
        "{shown} doesn't match any name in the SAN ({}).",
        names.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::fixture;

    fn leaf() -> Certificate {
        Certificate::from_der(&fixture("leaf.pem")).unwrap()
    }

    #[test]
    fn exact_dns_and_ip_matches() {
        let c = leaf();
        for (host, ok) in [
            ("api.example.test", true),
            ("API.example.test.", true),
            ("192.0.2.10", true),
            ("192.0.2.11", false),
            ("foo.example.test", false),
            ("example.test", false),
        ] {
            assert_eq!(
                hostname_check(&c, host).status == Status::Pass,
                ok,
                "{host}"
            );
        }
        assert_eq!(
            hostname_check(&c, "foo.example.test").explanation,
            "foo.example.test doesn't match any name in the SAN \
             (api.example.test, *.apps.example.test, 192.0.2.10)."
        );
    }

    #[test]
    fn common_name_is_never_used() {
        let mut c = leaf();
        c.extensions
            .retain(|e| e.oid != crate::oids::SUBJECT_ALT_NAME);
        let check = hostname_check(&c, "api.example.test");
        assert_eq!(check.status, Status::Fail);
        assert!(
            check
                .explanation
                .ends_with("The common name isn't used for hostname checks.")
        );
    }

    #[test]
    fn unreadable_san_fails() {
        let mut c = leaf();
        let san = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == crate::oids::SUBJECT_ALT_NAME)
            .unwrap();
        san.value = vec![0x30, 0x03, 0x82, 0x01, 0xff];
        let check = hostname_check(&c, "api.example.test");
        assert_eq!(check.status, Status::Fail);
        assert_eq!(
            check.explanation,
            "The subject alternative name extension can't be read, so api.example.test can't be checked."
        );
    }

    #[test]
    fn host_text_is_escaped() {
        let check = hostname_check(&leaf(), "evil\nhost");
        assert!(!check.explanation.contains('\n'), "{}", check.explanation);
    }

    #[test]
    fn any_constraint_in_force_is_unsupported() {
        let mut s = NameConstraintState::new();
        let c = leaf();
        assert!(s.check(&c).is_none());
        let nc = NameConstraints {
            permitted: Vec::new(),
            excluded: Vec::new(),
            has_min_max: false,
        };
        s.add("Rusty Constrained CA", &nc);
        let check = s.check(&c).unwrap();
        assert_eq!(check.status, Status::Unsupported);
        assert_eq!(
            check.explanation,
            "Rusty Constrained CA sets name constraints, which Rusty ASN.1 doesn't check yet."
        );
    }
}
