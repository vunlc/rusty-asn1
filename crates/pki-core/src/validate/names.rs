//! Name constraints (RFC 5280 §4.2.1.10, §6.1.4 g) and hostname matching.
//!
//! Hostnames are matched against the subject alternative names only; the
//! common name is never used.
//!
//! Matching fails closed. A name of a constrained form that can't be read or
//! isn't well formed violates the constraints, a constrained name form Rusty
//! ASN.1 can't match is `Unsupported`, and so are subtrees with a minimum or
//! maximum.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cert::Certificate;
use crate::ext::{Constraint, GeneralName, NameConstraints};
use crate::name::{Name, sanitize_text};

use super::{Check, CheckKind, Status};

/// The most name-against-constraint comparisons made for one certificate.
/// More than this is `Unsupported`, so a hostile path can't make the check
/// slow.
pub const MAX_COMPARISONS: usize = 1 << 20;

/// The name forms Rusty ASN.1 matches against constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Dns,
    Email,
    Uri,
    Ip,
    Directory,
}

const FORMS: usize = 5;

impl Form {
    fn of_constraint(c: &Constraint) -> Option<Form> {
        Some(match c {
            Constraint::Dns(_) => Form::Dns,
            Constraint::Email(_) => Form::Email,
            Constraint::Uri(_) => Form::Uri,
            Constraint::Ip { .. } => Form::Ip,
            Constraint::Directory(_) => Form::Directory,
            Constraint::Other(_) => return None,
        })
    }

    fn of_name(n: &GeneralName) -> Option<Form> {
        Some(match n {
            GeneralName::Dns(_) => Form::Dns,
            GeneralName::Email(_) => Form::Email,
            GeneralName::Uri(_) => Form::Uri,
            GeneralName::Ip(_) => Form::Ip,
            GeneralName::Directory(_) => Form::Directory,
            GeneralName::Other(_) => return None,
        })
    }
}

/// Name constraints in force for the certificates below the CAs that set them.
#[derive(Debug, Default)]
pub struct NameConstraintState {
    /// Per form: one entry per CA with at least one permitted subtree of that
    /// form. A name must be within some subtree of every entry.
    permitted: [Vec<(String, Vec<Constraint>)>; FORMS],
    /// Per form: every excluded subtree and the CA that set it.
    excluded: [Vec<(String, Constraint)>; FORMS],
    /// Name forms constrained by some CA that Rusty ASN.1 can't match.
    unsupported_forms: Vec<(String, &'static str)>,
    /// The first CA whose subtrees use minimum or maximum.
    min_max: Option<String>,
}

impl NameConstraintState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `nc`, set by the CA called `ca_name`, for the certificates below it.
    pub fn add(&mut self, ca_name: &str, nc: &NameConstraints) {
        if nc.has_min_max && self.min_max.is_none() {
            self.min_max = Some(ca_name.to_string());
        }
        let mut permitted: [Vec<Constraint>; FORMS] = Default::default();
        for c in &nc.permitted {
            match Form::of_constraint(c) {
                Some(f) => permitted[f as usize].push(c.clone()),
                None => self.note_unsupported(ca_name, c),
            }
        }
        for (f, list) in permitted.into_iter().enumerate() {
            if !list.is_empty() {
                self.permitted[f].push((ca_name.to_string(), list));
            }
        }
        for c in &nc.excluded {
            match Form::of_constraint(c) {
                Some(f) => self.excluded[f as usize].push((ca_name.to_string(), c.clone())),
                None => self.note_unsupported(ca_name, c),
            }
        }
    }

    fn note_unsupported(&mut self, ca_name: &str, c: &Constraint) {
        if let Constraint::Other(form) = c
            && !self.unsupported_forms.iter().any(|(_, f)| f == form)
        {
            self.unsupported_forms.push((ca_name.to_string(), form));
        }
    }

    fn is_empty(&self) -> bool {
        self.min_max.is_none()
            && self.unsupported_forms.is_empty()
            && self.permitted.iter().all(Vec::is_empty)
            && self.excluded.iter().all(Vec::is_empty)
    }

    /// The CA that set the first constraint of form `f`, if any.
    fn first_ca(&self, f: Form) -> Option<&str> {
        self.permitted[f as usize]
            .first()
            .map(|(ca, _)| ca.as_str())
            .or_else(|| self.excluded[f as usize].first().map(|(ca, _)| ca.as_str()))
    }

    /// How many comparisons checking a name of form `f` takes.
    fn cost(&self, f: Form) -> usize {
        self.permitted[f as usize]
            .iter()
            .map(|(_, list)| list.len())
            .sum::<usize>()
            + self.excluded[f as usize].len()
    }

    /// The name-constraint check for `cert`; `None` when nothing constrains it.
    ///
    /// The caller skips self-issued certificates other than the target
    /// (RFC 5280 §6.1.3 b–c).
    pub fn check(&self, cert: &Certificate) -> Option<Check> {
        if self.is_empty() {
            return None;
        }
        let fail = |text: String| Some(Check::new(CheckKind::NameConstraints, Status::Fail, text));
        let unsupported =
            |text: String| Check::new(CheckKind::NameConstraints, Status::Unsupported, text);
        if let Some(ca) = &self.min_max {
            return Some(unsupported(format!(
                "{ca} uses minimum or maximum in its name constraints, which Rusty ASN.1 doesn't check."
            )));
        }
        let Ok(sans) = cert.subject_alt_names() else {
            return fail(
                "The subject alternative name extension can't be read, so the name constraints can't be checked."
                    .to_string(),
            );
        };

        // The names RFC 5280 §6.1.3 b–c checks: the subject, every SAN entry,
        // and without a SAN the subject's emailAddress values.
        let mut names = Vec::new();
        if !cert.subject.is_empty() {
            names.push(GeneralName::Directory(cert.subject.clone()));
        }
        let mut unreadable_email = false;
        match sans {
            Some(sans) => names.extend(sans),
            None => {
                for e in cert.subject.email_addresses() {
                    match e {
                        Ok(addr) => names.push(GeneralName::Email(addr)),
                        Err(_) => unreadable_email = true,
                    }
                }
            }
        }
        if unreadable_email && let Some(ca) = self.first_ca(Form::Email) {
            return fail(format!(
                "The subject has an emailAddress that can't be read, so it can't satisfy {ca}'s name constraints."
            ));
        }

        let work: usize = names
            .iter()
            .filter_map(Form::of_name)
            .map(|f| self.cost(f))
            .fold(0, usize::saturating_add);
        if work > MAX_COMPARISONS {
            return Some(unsupported(
                "The certificate has too many names to check against the name constraints in force."
                    .to_string(),
            ));
        }

        let mut used: Vec<&str> = Vec::new();
        let mut first_unsupported = None;
        for name in &names {
            match Form::of_name(name) {
                Some(f) => {
                    if let Some(check) = self.check_name(name, f, &mut used) {
                        return Some(check);
                    }
                }
                None => {
                    let GeneralName::Other(form) = name else {
                        continue;
                    };
                    if first_unsupported.is_none()
                        && let Some((ca, _)) =
                            self.unsupported_forms.iter().find(|(_, f)| f == form)
                    {
                        first_unsupported = Some(unsupported(format!(
                            "{ca} constrains {form} names, which Rusty ASN.1 can't check."
                        )));
                    }
                }
            }
        }
        // A violation outranks a name that can't be checked.
        if first_unsupported.is_some() {
            return first_unsupported;
        }
        if used.is_empty() {
            return None;
        }
        Some(Check::new(
            CheckKind::NameConstraints,
            Status::Pass,
            format!(
                "All names are within {}'s name constraints.",
                join_and(&used)
            ),
        ))
    }

    /// Checks one name of form `f`; `Some` is a failure. `used` collects the
    /// CAs whose constraints applied.
    fn check_name<'s>(
        &'s self,
        name: &GeneralName,
        f: Form,
        used: &mut Vec<&'s str>,
    ) -> Option<Check> {
        let permitted = &self.permitted[f as usize];
        let excluded = &self.excluded[f as usize];
        let ca = self.first_ca(f)?;
        let fail = |text: String| Some(Check::new(CheckKind::NameConstraints, Status::Fail, text));
        let shown = name_text(name);
        match name {
            GeneralName::Dns(d) if !valid_dns_name(d, true) => {
                return fail(format!(
                    "{shown} isn't a valid DNS name, so it can't satisfy {ca}'s name constraints."
                ));
            }
            GeneralName::Email(a) if !valid_email(a) => {
                return fail(format!(
                    "{shown} isn't a valid email address, so it can't satisfy {ca}'s name constraints."
                ));
            }
            GeneralName::Uri(u) => match uri_host(u) {
                None => {
                    return fail(format!(
                        "{shown} has no host, so it can't satisfy {ca}'s name constraints."
                    ));
                }
                Some(h) if !(h.starts_with('[') || valid_dns_name(h, false)) => {
                    return fail(format!(
                        "{shown} has a host that isn't a valid DNS name, so it can't satisfy {ca}'s name constraints."
                    ));
                }
                Some(_) => {}
            },
            _ => {}
        }
        for (ca, list) in permitted {
            note(used, ca);
            if !list.iter().any(|c| within(name, c)) {
                return fail(format!("{shown} is outside the names {ca} permits."));
            }
        }
        for (ca, c) in excluded {
            note(used, ca);
            if within(name, c) || wildcard_reaches(name, c) {
                return fail(format!("{shown} is in a subtree {ca} excludes."));
            }
        }
        None
    }
}

fn note<'s>(used: &mut Vec<&'s str>, ca: &'s str) {
    if !used.contains(&ca) {
        used.push(ca);
    }
}

/// "A", "A and B", "A, B and C".
fn join_and(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn name_text(n: &GeneralName) -> String {
    match n {
        GeneralName::Dns(s) | GeneralName::Email(s) | GeneralName::Uri(s) => sanitize_text(s),
        GeneralName::Ip(ip) => ip_text(ip),
        GeneralName::Directory(name) => name.display(),
        GeneralName::Other(form) => (*form).to_string(),
    }
}

/// Whether `name` is within the subtree `c`. Different forms never match.
fn within(name: &GeneralName, c: &Constraint) -> bool {
    match (name, c) {
        (GeneralName::Dns(n), Constraint::Dns(c)) => dns_within(n, c),
        (GeneralName::Email(n), Constraint::Email(c)) => email_within(n, c),
        (GeneralName::Uri(n), Constraint::Uri(c)) => uri_within(n, c) == Some(true),
        (GeneralName::Ip(n), Constraint::Ip { addr, mask }) => ip_within(n, addr, mask),
        (GeneralName::Directory(n), Constraint::Directory(c)) => dn_within(n, c),
        _ => false,
    }
}

/// Whether a wildcard dNSName such as `*.example.test` covers a host inside
/// the excluded subtree `c` without being within it by string matching: an
/// exclusion of `bad.example.test` must also reject `*.example.test`.
fn wildcard_reaches(name: &GeneralName, c: &Constraint) -> bool {
    let (GeneralName::Dns(n), Constraint::Dns(c)) = (name, c) else {
        return false;
    };
    let Some(rest) = strip_dot(n).strip_prefix("*.") else {
        return false;
    };
    let c = strip_dot(c);
    // The wildcard covers exactly one label more than `rest`.
    c.len() > rest.len() + 1
        && ends_with_ci(c, rest)
        && c.as_bytes()[c.len() - rest.len() - 1] == b'.'
        && !c.as_bytes()[..c.len() - rest.len() - 1].contains(&b'.')
}

/// One trailing dot is the same fully qualified name without it.
fn strip_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Letters, digits, `-` and `_` in non-empty dot-separated labels, with one
/// optional trailing dot. With `wildcard`, the first label may be `*`.
fn valid_dns_name(name: &str, wildcard: bool) -> bool {
    let name = strip_dot(name);
    !name.is_empty()
        && name.split('.').enumerate().all(|(i, label)| {
            (wildcard && i == 0 && label == "*")
                || (!label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        })
}

/// A local part and a host, both non-empty.
fn valid_email(addr: &str) -> bool {
    addr.rsplit_once('@')
        .is_some_and(|(local, host)| !local.is_empty() && !strip_dot(host).is_empty())
}

/// Whether the DNS name `name` is within the dNSName constraint `constraint`
/// (ASCII case-insensitive). An empty constraint matches every name, one that
/// starts with `.` matches only names below it, and any other matches the name
/// itself and the names below it.
pub fn dns_within(name: &str, constraint: &str) -> bool {
    let (name, constraint) = (strip_dot(name), strip_dot(constraint));
    if constraint.is_empty() {
        return true;
    }
    if constraint.starts_with('.') {
        return ends_with_ci(name, constraint);
    }
    name.eq_ignore_ascii_case(constraint)
        || (name.len() > constraint.len()
            && ends_with_ci(name, constraint)
            && name.as_bytes()[name.len() - constraint.len() - 1] == b'.')
}

/// Whether the email address `addr` is within the rfc822Name constraint
/// `constraint`. A constraint with `@` is one mailbox (local part compared
/// exactly, host case-insensitively), one that starts with `.` matches hosts
/// below it, and any other matches that host exactly. An address without
/// `@` is never within anything.
pub fn email_within(addr: &str, constraint: &str) -> bool {
    let Some((local, host)) = addr.rsplit_once('@') else {
        return false;
    };
    let host = strip_dot(host);
    if let Some((c_local, c_host)) = constraint.rsplit_once('@') {
        return local == c_local && host.eq_ignore_ascii_case(strip_dot(c_host));
    }
    let constraint = strip_dot(constraint);
    if constraint.starts_with('.') {
        ends_with_ci(host, constraint)
    } else {
        host.eq_ignore_ascii_case(constraint)
    }
}

/// The host of `uri`: the authority after `scheme://`, without `userinfo@`
/// and `:port`. A bracketed IPv6 literal is returned with its brackets.
fn uri_host(uri: &str) -> Option<&str> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') {
        &host_port[..=host_port.find(']')?]
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    (!host.is_empty()).then_some(host)
}

/// Whether the host of `uri` is within the URI constraint `constraint`;
/// `None` when the URI has no host. A constraint that starts with `.` matches
/// hosts below it; any other matches that host exactly, case-insensitively.
pub fn uri_within(uri: &str, constraint: &str) -> Option<bool> {
    let host = strip_dot(uri_host(uri)?);
    let constraint = strip_dot(constraint);
    Some(if constraint.starts_with('.') {
        ends_with_ci(host, constraint)
    } else {
        host.eq_ignore_ascii_case(constraint)
    })
}

/// Whether `ip` is in the subnet `addr`/`mask`. Addresses of different
/// families never match.
pub fn ip_within(ip: &[u8], addr: &[u8], mask: &[u8]) -> bool {
    matches!(ip.len(), 4 | 16)
        && ip.len() == addr.len()
        && ip.len() == mask.len()
        && ip
            .iter()
            .zip(addr)
            .zip(mask)
            .all(|((i, a), m)| i & m == a & m)
}

/// Whether `name` is `base` or below it (RFC 5280 §7.1 comparison of the
/// leading RDNs).
pub fn dn_within(name: &Name, base: &Name) -> bool {
    name.is_within(base)
}

fn ip_text(ip: &[u8]) -> String {
    match ip.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(ip).expect("4 bytes")).to_string(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(ip).expect("16 bytes")).to_string(),
        _ => hex::encode_upper(ip),
    }
}

/// `host` as an IP address, also in the bracketed `[::1]` form.
fn parse_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let inner = host.strip_prefix('[')?.strip_suffix(']')?;
    inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Checks that `host` is a hostname that can be matched. Internationalised
/// names must be given in their ASCII (`xn--`) form.
fn hostname_syntax(host: &str, shown: &str) -> Result<(), Check> {
    let fail = |text: String| Err(Check::new(CheckKind::Hostname, Status::Fail, text));
    if !host.is_ascii() {
        return Err(Check::new(
            CheckKind::Hostname,
            Status::Unsupported,
            format!(
                "{shown} isn't plain ASCII. Rusty ASN.1 can't convert internationalised hostnames, so enter its xn-- form."
            ),
        ));
    }
    let name = strip_dot(host);
    if name.is_empty() {
        return fail("The hostname is empty. Enter the name of the server to check.".to_string());
    }
    if name.contains('*') {
        return fail(format!(
            "{shown} contains a wildcard. Enter the exact hostname to check."
        ));
    }
    if name.len() > 253 {
        return fail(format!(
            "{shown} isn't a valid hostname: it is longer than 253 characters."
        ));
    }
    for label in name.split('.') {
        if label.is_empty() {
            return fail(format!(
                "{shown} isn't a valid hostname: it has an empty label."
            ));
        }
        if label.len() > 63 {
            return fail(format!(
                "{shown} isn't a valid hostname: a label is longer than 63 characters."
            ));
        }
        if let Some(c) = label
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
        {
            return fail(format!(
                "{shown} isn't a valid hostname: it contains the character '{}'.",
                sanitize_text(&c.to_string())
            ));
        }
    }
    Ok(())
}

/// Whether the SAN dNSName `pattern` (lowercase) matches `host` (lowercase,
/// without a trailing dot). A wildcard must be the whole leftmost label of a
/// pattern with at least two more labels, and covers exactly one label.
fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = strip_dot(pattern);
    if let Some(rest) = pattern.strip_prefix("*.") {
        return rest.contains('.')
            && !rest.contains('*')
            && host.len() > rest.len() + 1
            && host.ends_with(rest)
            && host.as_bytes()[host.len() - rest.len() - 1] == b'.'
            && !host.as_bytes()[..host.len() - rest.len() - 1].contains(&b'.');
    }
    pattern == host
}

/// Checks `host` against the SAN dNSName and iPAddress entries of `cert`.
/// An IP address matches only iPAddress entries; a DNS name matches a
/// dNSName exactly or through a leftmost `*` label, ASCII case-insensitively.
pub fn hostname_check(cert: &Certificate, host: &str) -> Check {
    let shown = sanitize_text(host);
    let fail = |text: String| Check::new(CheckKind::Hostname, Status::Fail, text);
    let pass = |text: String| Check::new(CheckKind::Hostname, Status::Pass, text);
    let ip = parse_ip(host);
    if ip.is_none()
        && let Err(check) = hostname_syntax(host, &shown)
    {
        return check;
    }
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
    match ip {
        Some(ip) => {
            let bytes = match ip {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            if ips.contains(&bytes.as_slice()) {
                return pass(format!("{shown} matches an IP address in the SAN."));
            }
        }
        None => {
            let lower = host.to_ascii_lowercase();
            let wanted = strip_dot(&lower);
            if dns
                .iter()
                .any(|d| dns_pattern_matches(&d.to_ascii_lowercase(), wanted))
            {
                return pass(format!("{shown} matches a DNS name in the SAN."));
            }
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

    fn cert(name: &str) -> Certificate {
        Certificate::from_der(&fixture(name)).unwrap()
    }

    #[test]
    fn dns_rules() {
        assert!(
            dns_within("api.example.test", "example.test")
                && dns_within("example.test", "example.test")
        );
        assert!(!dns_within("badexample.test", "example.test"));
        assert!(
            dns_within("a.example.test", ".example.test")
                && !dns_within("example.test", ".example.test")
        );
        assert!(dns_within("anything", ""));
    }

    #[test]
    fn email_uri_ip_rules() {
        assert!(
            email_within("ops@example.test", "example.test")
                && !email_within("ops@sub.example.test", "example.test")
        );
        assert!(
            email_within("ops@sub.example.test", ".example.test")
                && email_within("ops@Example.Test", "ops@example.test")
        );
        assert_eq!(
            uri_within("http://user@host.example.test:8080/x", ".example.test"),
            Some(true)
        );
        assert_eq!(uri_within("urn:isbn:123", "example.test"), None);
        assert!(
            ip_within(&[192, 0, 2, 5], &[192, 0, 2, 0], &[255, 255, 255, 0])
                && !ip_within(&[192, 0, 3, 5], &[192, 0, 2, 0], &[255, 255, 255, 0])
        );
        assert!(!ip_within(&[0; 16], &[192, 0, 2, 0], &[255, 255, 255, 0]));
    }

    #[test]
    fn hostname_wildcards() {
        let leaf = cert("leaf.pem");
        for (h, ok) in [
            ("api.example.test", true),
            ("API.example.test.", true),
            ("x.apps.example.test", true),
            ("a.b.apps.example.test", false),
            ("apps.example.test", false),
            ("192.0.2.10", true),
            ("foo.example.test", false),
        ] {
            assert_eq!(hostname_check(&leaf, h).status == Status::Pass, ok, "{h}");
        }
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

    // ----- name constraints -----

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len = n.to_be_bytes();
            let skip = len.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (len.len() - skip) as u8);
            out.extend_from_slice(&len[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// `leaf.pem` with its SAN replaced by `entries` (tag, value), or removed.
    fn with_san(entries: Option<&[(u8, &[u8])]>) -> Certificate {
        let mut c = leaf();
        match entries {
            None => c
                .extensions
                .retain(|e| e.oid != crate::oids::SUBJECT_ALT_NAME),
            Some(entries) => {
                let content: Vec<u8> = entries.iter().flat_map(|(t, v)| der(*t, v)).collect();
                let san = c
                    .extensions
                    .iter_mut()
                    .find(|e| e.oid == crate::oids::SUBJECT_ALT_NAME)
                    .unwrap();
                san.value = der(0x30, &content);
            }
        }
        c
    }

    fn dns_san(names: &[&str]) -> Certificate {
        let entries: Vec<(u8, &[u8])> = names.iter().map(|n| (0x82, n.as_bytes())).collect();
        with_san(Some(&entries))
    }

    fn nc(permitted: Vec<Constraint>, excluded: Vec<Constraint>) -> NameConstraints {
        NameConstraints {
            permitted,
            excluded,
            has_min_max: false,
        }
    }

    fn dns(s: &str) -> Constraint {
        Constraint::Dns(s.to_string())
    }

    fn state(cas: &[(&str, NameConstraints)]) -> NameConstraintState {
        let mut s = NameConstraintState::new();
        for (ca, nc) in cas {
            s.add(ca, nc);
        }
        s
    }

    fn checked(s: &NameConstraintState, c: &Certificate) -> (Status, String) {
        let check = s.check(c).expect("a name-constraint check");
        assert_eq!(check.kind, CheckKind::NameConstraints);
        (check.status, check.explanation)
    }

    #[test]
    fn nothing_in_force_records_no_check() {
        assert!(NameConstraintState::new().check(&leaf()).is_none());
        // Only DNS names are constrained, and the certificate has none: its
        // subject is a directory name and it has no SAN.
        let s = state(&[("CA", nc(vec![dns("example.test")], Vec::new()))]);
        assert!(s.check(&with_san(None)).is_none());
    }

    #[test]
    fn every_ca_must_permit_the_name() {
        let s = state(&[
            ("Outer CA", nc(vec![dns("example.test")], Vec::new())),
            ("Inner CA", nc(vec![dns("example.test")], Vec::new())),
        ]);
        assert_eq!(
            checked(&s, &leaf()),
            (
                Status::Pass,
                "All names are within Outer CA and Inner CA's name constraints.".to_string()
            )
        );
        let s = state(&[
            ("Outer CA", nc(vec![dns("example.test")], Vec::new())),
            ("Inner CA", nc(vec![dns("apps.example.test")], Vec::new())),
        ]);
        assert_eq!(
            checked(&s, &leaf()),
            (
                Status::Fail,
                "api.example.test is outside the names Inner CA permits.".to_string()
            )
        );
    }

    #[test]
    fn permitted_forms_are_independent() {
        // An IPv6-only permitted range forbids every IPv4 address, but the DNS
        // names are unconstrained.
        let s = state(&[(
            "CA",
            nc(
                vec![Constraint::Ip {
                    addr: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    mask: vec![0xff; 4].into_iter().chain(vec![0; 12]).collect(),
                }],
                Vec::new(),
            ),
        )]);
        assert_eq!(
            checked(&s, &leaf()),
            (
                Status::Fail,
                "192.0.2.10 is outside the names CA permits.".to_string()
            )
        );
    }

    #[test]
    fn email_and_uri_and_directory_constraints() {
        // C=US, O=Rusty ASN.1 Tests: the leaf's subject is below it.
        let org = Name {
            rdns: leaf().subject.rdns[..2].to_vec(),
            der: Vec::new(),
        };
        let s = state(&[(
            "CA",
            nc(
                vec![
                    Constraint::Email(".example.test".into()),
                    Constraint::Uri("api.example.test".into()),
                ],
                Vec::new(),
            ),
        )]);
        // ops@example.test's host is example.test, not below it.
        assert_eq!(
            checked(&s, &leaf()).1,
            "ops@example.test is outside the names CA permits."
        );
        let s = state(&[(
            "CA",
            nc(
                vec![
                    Constraint::Email("example.test".into()),
                    Constraint::Uri("API.example.test".into()),
                    Constraint::Directory(org.clone()),
                ],
                Vec::new(),
            ),
        )]);
        assert_eq!(checked(&s, &leaf()).0, Status::Pass);
        let s = state(&[(
            "CA",
            nc(Vec::new(), vec![Constraint::Directory(org.clone())]),
        )]);
        assert_eq!(
            checked(&s, &leaf()).1,
            "CN=api.example.test, O=Rusty ASN.1 Tests, C=US is in a subtree CA excludes."
        );
    }

    #[test]
    fn uri_without_host_fails() {
        let c = with_san(Some(&[(0x86, b"urn:isbn:123")]));
        let s = state(&[(
            "CA",
            nc(Vec::new(), vec![Constraint::Uri(".bad.test".into())]),
        )]);
        assert_eq!(
            checked(&s, &c),
            (
                Status::Fail,
                "urn:isbn:123 has no host, so it can't satisfy CA's name constraints.".to_string()
            )
        );
        let c = with_san(Some(&[(0x86, b"http://%62ad.test/")]));
        assert_eq!(
            checked(&s, &c).1,
            "http://%62ad.test/ has a host that isn't a valid DNS name, so it can't satisfy CA's name constraints."
        );
    }

    #[test]
    fn exclusions_cannot_be_dodged() {
        let s = state(&[(
            "CA",
            nc(
                Vec::new(),
                vec![dns("x.apps.example.test"), dns("bad.example.test")],
            ),
        )]);
        // The wildcard covers x.apps.example.test.
        assert_eq!(
            checked(&s, &leaf()).1,
            "*.apps.example.test is in a subtree CA excludes."
        );
        // A trailing dot names the same host.
        assert_eq!(
            checked(&s, &dns_san(&["BAD.example.test."])).1,
            "BAD.example.test. is in a subtree CA excludes."
        );
        // A malformed name can't be matched, so it is a violation.
        assert_eq!(
            checked(&s, &dns_san(&["bad.example.test\u{1}"])),
            (
                Status::Fail,
                "bad.example.test\\01 isn't a valid DNS name, so it can't satisfy CA's name constraints."
                    .to_string()
            )
        );
        // *.example.test covers bad.example.test.
        assert_eq!(
            checked(&s, &dns_san(&["*.example.test"])).1,
            "*.example.test is in a subtree CA excludes."
        );
        // A wildcard covers one label only: x.apps.example.test is two below
        // example.test, and nothing excluded is one below other.example.test.
        assert_eq!(
            checked(&s, &dns_san(&["*.other.example.test", "*.test"])).0,
            Status::Pass
        );
    }

    #[test]
    fn subject_email_is_checked_without_a_san() {
        use crate::name::{Atv, Rdn};
        let email = |tag: u8, value: &[u8]| {
            let mut c = with_san(None);
            c.subject.rdns.push(Rdn(vec![Atv {
                oid: crate::oids::AT_EMAIL_ADDRESS,
                tag,
                value: value.to_vec(),
            }]));
            c
        };
        let s = state(&[(
            "CA",
            nc(vec![Constraint::Email("example.test".into())], Vec::new()),
        )]);
        assert_eq!(
            checked(&s, &email(0x16, b"ops@example.test")).0,
            Status::Pass
        );
        assert_eq!(
            checked(&s, &email(0x16, b"ops@example.org")).1,
            "ops@example.org is outside the names CA permits."
        );
        assert_eq!(
            checked(&s, &email(0x16, &[0xff, 0x40])),
            (
                Status::Fail,
                "The subject has an emailAddress that can't be read, so it can't satisfy CA's name constraints."
                    .to_string()
            )
        );
        // With a SAN, the subject's emailAddress isn't an email name.
        let mut c = leaf();
        c.subject = email(0x16, b"ops@example.org").subject;
        assert_eq!(checked(&s, &c).0, Status::Pass);
    }

    #[test]
    fn unreadable_san_fails_name_constraints() {
        let c = with_san(Some(&[(0x82, &[0xff])]));
        let s = state(&[("CA", nc(vec![dns("example.test")], Vec::new()))]);
        assert_eq!(
            checked(&s, &c),
            (
                Status::Fail,
                "The subject alternative name extension can't be read, so the name constraints can't be checked."
                    .to_string()
            )
        );
    }

    #[test]
    fn min_max_and_unknown_forms_are_unsupported() {
        let mut with_min = nc(vec![dns("example.test")], Vec::new());
        with_min.has_min_max = true;
        let s = state(&[("CA", with_min)]);
        assert_eq!(
            checked(&s, &leaf()),
            (
                Status::Unsupported,
                "CA uses minimum or maximum in its name constraints, which Rusty ASN.1 doesn't check."
                    .to_string()
            )
        );

        let s = state(&[("CA", nc(vec![Constraint::Other("otherName")], Vec::new()))]);
        // A form the certificate doesn't use doesn't constrain it.
        assert!(s.check(&leaf()).is_none());
        let other = with_san(Some(&[(0xa0, b""), (0x82, b"api.example.test")]));
        assert_eq!(
            checked(&s, &other),
            (
                Status::Unsupported,
                "CA constrains otherName names, which Rusty ASN.1 can't check.".to_string()
            )
        );
        // A violation outranks a name that can't be checked.
        let s = state(&[(
            "CA",
            nc(
                vec![Constraint::Other("otherName"), dns("example.org")],
                Vec::new(),
            ),
        )]);
        assert_eq!(checked(&s, &other).0, Status::Fail);
    }

    #[test]
    fn work_is_bounded() {
        let names: Vec<String> = (0..1100).map(|i| format!("h{i}.example.test")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let c = dns_san(&refs);
        let list: Vec<Constraint> = (0..1000)
            .map(|i| dns(&format!("n{i}.example.test")))
            .collect();
        let s = state(&[("CA", nc(list, Vec::new()))]);
        let start = std::time::Instant::now();
        assert_eq!(
            checked(&s, &c),
            (
                Status::Unsupported,
                "The certificate has too many names to check against the name constraints in force."
                    .to_string()
            )
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn constraint_explanations_escape_names() {
        let s = state(&[("CA", nc(vec![dns("example.test")], Vec::new()))]);
        let c = with_san(Some(&[(0x81, b"a\nb@example.org")]));
        // Email names aren't constrained, so nothing is checked.
        assert!(s.check(&c).is_none());
        let s = state(&[(
            "CA",
            nc(vec![Constraint::Email("example.test".into())], Vec::new()),
        )]);
        let check = s.check(&c).unwrap();
        assert_eq!(
            check.explanation,
            "a\\0Ab@example.org is outside the names CA permits."
        );
    }

    // ----- hostname syntax and wildcards -----

    #[test]
    fn hostname_syntax_is_checked_first() {
        let c = leaf();
        for (host, text) in [
            (
                "",
                "The hostname is empty. Enter the name of the server to check.",
            ),
            (
                ".",
                "The hostname is empty. Enter the name of the server to check.",
            ),
            (
                "*.apps.example.test",
                "*.apps.example.test contains a wildcard. Enter the exact hostname to check.",
            ),
            (
                "api..example.test",
                "api..example.test isn't a valid hostname: it has an empty label.",
            ),
            (
                "api example.test",
                "api example.test isn't a valid hostname: it contains the character ' '.",
            ),
        ] {
            let check = hostname_check(&c, host);
            assert_eq!(
                (check.status, check.explanation.as_str()),
                (Status::Fail, text),
                "{host:?}"
            );
        }
        let idn = hostname_check(&c, "bücher.example.test");
        assert_eq!(idn.status, Status::Unsupported);
        assert_eq!(
            idn.explanation,
            "bücher.example.test isn't plain ASCII. Rusty ASN.1 can't convert internationalised hostnames, so enter its xn-- form."
        );
    }

    #[test]
    fn wildcard_patterns_are_narrow() {
        let c = dns_san(&[
            "*.test",
            "f*.example.test",
            "*.*.example.org",
            "192.0.2.10",
            "*.example.net.",
        ]);
        for (host, ok) in [
            ("example.test", false),
            ("a.test", false),
            ("foo.example.test", false),
            ("a.b.example.org", false),
            ("192.0.2.10", false),
            ("a.example.net", true),
            ("A.Example.Net.", true),
            ("example.net", false),
        ] {
            assert_eq!(
                hostname_check(&c, host).status == Status::Pass,
                ok,
                "{host}"
            );
        }
    }

    #[test]
    fn ip_hosts_match_only_ip_entries() {
        let c = with_san(Some(&[
            (0x82, b"2001:db8::1"),
            (
                0x87,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            ),
        ]));
        assert_eq!(hostname_check(&c, "2001:db8::1").status, Status::Fail);
        assert_eq!(hostname_check(&c, "2001:db8::2").status, Status::Pass);
        assert_eq!(hostname_check(&c, "[2001:db8::2]").status, Status::Pass);
    }
}
