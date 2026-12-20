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

    /// The most work checking one name of form `f` takes: one unit per
    /// constraint, except that a directoryName constraint costs one unit per
    /// attribute in it, since matching compares the name RDN by RDN.
    fn cost(&self, f: Form) -> usize {
        self.permitted[f as usize]
            .iter()
            .flat_map(|(_, list)| list)
            .chain(self.excluded[f as usize].iter().map(|(_, c)| c))
            .map(constraint_cost)
            .fold(0, usize::saturating_add)
    }

    /// The work budget `names` needs; more than [`MAX_COMPARISONS`] is
    /// Unsupported.
    fn work(&self, names: &[GeneralName]) -> usize {
        names
            .iter()
            .filter_map(Form::of_name)
            .map(|f| self.cost(f))
            .fold(0, usize::saturating_add)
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

        if self.work(&names) > MAX_COMPARISONS {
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
            GeneralName::Uri(u) => {
                let problem = match uri_host(u) {
                    UriHost::Dns(_) => None,
                    UriHost::None => Some(format!("{shown} has no host")),
                    UriHost::Ip => Some(format!("{shown}'s host is an IP address")),
                    UriHost::Malformed => Some(format!("{shown} isn't a well-formed URI")),
                    UriHost::Invalid => {
                        Some(format!("{shown} has a host that isn't a valid DNS name"))
                    }
                };
                if let Some(problem) = problem {
                    return fail(format!(
                        "{problem}, so it can't satisfy {ca}'s name constraints."
                    ));
                }
            }
            _ => {}
        }
        for (ca, list) in permitted {
            note(used, ca);
            if !permits(name, list) {
                return fail(format!("{shown} is outside the names {ca} permits."));
            }
        }
        for (ca, c) in excluded {
            note(used, ca);
            if excludes(name, c) {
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

/// See [`NameConstraintState::cost`].
fn constraint_cost(c: &Constraint) -> usize {
    match c {
        Constraint::Directory(base) => base.rdns.iter().map(|r| r.0.len()).sum::<usize>().max(1),
        _ => 1,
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

/// Whether one CA's permitted subtrees of `name`'s form admit it. An
/// IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address it
/// carries: when the CA permits IPv4 subtrees, that address must be inside
/// one of them.
fn permits(name: &GeneralName, list: &[Constraint]) -> bool {
    if let GeneralName::Ip(ip) = name
        && let Some(v4) = mapped_v4(ip)
        && list
            .iter()
            .any(|c| matches!(c, Constraint::Ip { addr, .. } if addr.len() == 4))
    {
        return list.iter().any(|c| ip_in(v4, c));
    }
    list.iter().any(|c| within(name, c))
}

/// Whether the excluded subtree `c` covers `name`. Besides plain matching, a
/// wildcard dNSName that reaches an excluded host is excluded, and an IPv6
/// address that embeds an IPv4 address (mapped `::ffff:0:0/96` or the
/// deprecated compatible `::/96`) is also checked as that IPv4 address.
fn excludes(name: &GeneralName, c: &Constraint) -> bool {
    if within(name, c) || wildcard_reaches(name, c) {
        return true;
    }
    match name {
        GeneralName::Ip(ip) => mapped_v4(ip)
            .or_else(|| compatible_v4(ip))
            .is_some_and(|v4| ip_in(v4, c)),
        _ => false,
    }
}

fn ip_in(ip: &[u8], c: &Constraint) -> bool {
    matches!(c, Constraint::Ip { addr, mask } if ip_within(ip, addr, mask))
}

/// The IPv4 address in an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
fn mapped_v4(ip: &[u8]) -> Option<&[u8]> {
    (ip.len() == 16 && ip[..10] == [0; 10] && ip[10..12] == [0xff, 0xff]).then(|| &ip[12..])
}

/// The IPv4 address in a deprecated IPv4-compatible IPv6 address
/// (`::a.b.c.d`). `::` and `::1` are the unspecified and loopback addresses,
/// not compatible ones (RFC 4291 §2.5.5.1).
fn compatible_v4(ip: &[u8]) -> Option<&[u8]> {
    (ip.len() == 16 && ip[..12] == [0; 12] && !matches!(ip[12..], [0, 0, 0, 0 | 1]))
        .then(|| &ip[12..])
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

/// Letters, digits, `-` and `_` in dot-separated labels of 1 to 63
/// characters, at most 253 characters in all, with one optional trailing
/// dot. With `wildcard`, the first label may be `*`.
fn valid_dns_name(name: &str, wildcard: bool) -> bool {
    let name = strip_dot(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').enumerate().all(|(i, label)| {
            (wildcard && i == 0 && label == "*")
                || ((1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        })
}

/// A non-empty local part of printable ASCII other than `@` (no spaces or
/// control characters), and a host that is a valid DNS name.
fn valid_email(addr: &str) -> bool {
    addr.rsplit_once('@').is_some_and(|(local, host)| {
        !local.is_empty()
            && local.bytes().all(|b| b.is_ascii_graphic() && b != b'@')
            && valid_dns_name(host, false)
    })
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

/// What a URI's authority holds, for URI name constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UriHost<'a> {
    /// A host that is a valid DNS name.
    Dns(&'a str),
    /// No `scheme://` authority, or an empty host.
    None,
    /// An IP literal: RFC 5280 §4.2.1.10 says such a URI can't satisfy URI
    /// constraints.
    Ip,
    /// An authority that parsers might read differently: a backslash, more
    /// than one `@`, characters RFC 3986 doesn't allow, or text after `]`.
    Malformed,
    /// A host that isn't a valid DNS name, such as a percent-encoded one.
    Invalid,
}

/// RFC 3986 scheme: a letter, then letters, digits, `+`, `-` and `.`.
fn valid_scheme(scheme: &str) -> bool {
    scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// RFC 3986 userinfo: unreserved, percent-encoded, sub-delims and `:`.
fn valid_userinfo(user: &str) -> bool {
    let b = user.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if !(i + 2 < b.len()
                    && b[i + 1].is_ascii_hexdigit()
                    && b[i + 2].is_ascii_hexdigit())
                {
                    return false;
                }
                i += 3;
                continue;
            }
            c if c.is_ascii_alphanumeric() => {}
            b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+'
            | b',' | b';' | b'=' | b':' => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

/// The host of `uri`: the authority after `scheme://`, which ends at the
/// first `/`, `?` or `#`, without `userinfo@` and `:port`. Anything a URL
/// parser might read differently is `Malformed`, never a guess.
fn uri_host(uri: &str) -> UriHost<'_> {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return UriHost::None;
    };
    if !valid_scheme(scheme) {
        return UriHost::Malformed;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // WHATWG parsers end the authority at a backslash; RFC 3986 doesn't.
    if authority.contains('\\') {
        return UriHost::Malformed;
    }
    let host_port = match authority.split_once('@') {
        Some((user, host_port)) => {
            if host_port.contains('@') || !valid_userinfo(user) {
                return UriHost::Malformed;
            }
            host_port
        }
        None => authority,
    };
    let valid_port = |port: &str| port.bytes().all(|b| b.is_ascii_digit());
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((literal, tail)) = bracketed.split_once(']') else {
            return UriHost::Malformed;
        };
        let port_ok = tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port);
        if !port_ok || literal.parse::<Ipv6Addr>().is_err() {
            return UriHost::Malformed;
        }
        return UriHost::Ip;
    }
    let (host, port) = host_port.split_once(':').unwrap_or((host_port, ""));
    if !valid_port(port) {
        return UriHost::Malformed;
    }
    if host.is_empty() {
        UriHost::None
    } else if ends_in_number(host) {
        UriHost::Ip
    } else if valid_dns_name(host, false) {
        UriHost::Dns(host)
    } else {
        UriHost::Invalid
    }
}

/// WHATWG's "ends in a number": the last label, ignoring one trailing dot,
/// is all digits or `0x` hex, so a URL parser reads the host as IPv4
/// (`3221225985`, `192.0.2.1.`, `0xc0.0.2.1`, `010.0.0.1`).
fn ends_in_number(host: &str) -> bool {
    let last = strip_dot(host).rsplit('.').next().unwrap_or("");
    if let Some(hex) = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the host of `uri` is within the URI constraint `constraint`;
/// `None` when the URI has no host that is a DNS name (no host, an IP
/// literal, or a malformed authority). A constraint that starts with `.`
/// matches hosts below it; any other matches that host exactly,
/// case-insensitively.
pub fn uri_within(uri: &str, constraint: &str) -> Option<bool> {
    let UriHost::Dns(host) = uri_host(uri) else {
        return None;
    };
    let (host, constraint) = (strip_dot(host), strip_dot(constraint));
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

    #[test]
    fn san_names_in_a_mismatch_are_escaped() {
        // Final review M9 (b): a hostile dNSName in the list of SAN names.
        let mut c = leaf();
        let san = c
            .extensions
            .iter_mut()
            .find(|e| e.oid == crate::oids::SUBJECT_ALT_NAME)
            .unwrap();
        let name = b"evil\nPASS \x1b[2Jok";
        let mut value = vec![0x30, name.len() as u8 + 2, 0x82, name.len() as u8];
        value.extend_from_slice(name);
        san.value = value;
        let check = hostname_check(&c, "api.example.test");
        assert_eq!(check.status, Status::Fail);
        assert_eq!(
            check.explanation,
            "api.example.test doesn't match any name in the SAN (evil\\0APASS \\1B[2Jok)."
        );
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
        // 1024 names against 1024 constraints is exactly MAX_COMPARISONS.
        // "example.test" comes first, so each name matches at once.
        let list: Vec<Constraint> = std::iter::once(dns("example.test"))
            .chain((1..1024).map(|i| dns(&format!("n{i}.example.test"))))
            .collect();
        assert_eq!(list.len() * 1024, MAX_COMPARISONS);
        let s = state(&[("CA", nc(list, Vec::new()))]);
        let names: Vec<String> = (0..1025).map(|i| format!("h{i}.example.test")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(checked(&s, &dns_san(&refs[..1024])).0, Status::Pass);
        assert_eq!(
            checked(&s, &dns_san(&refs)),
            (
                Status::Unsupported,
                "The certificate has too many names to check against the name constraints in force."
                    .to_string()
            )
        );
    }

    #[test]
    fn dns_names_over_the_length_limits_are_invalid() {
        let s = state(&[("CA", nc(Vec::new(), vec![dns("bad.test")]))]);
        let long_label = format!("{}.good.test", "a".repeat(64));
        let long_name = format!("{}good.test", "abcdefghi.".repeat(25));
        for name in [long_label, long_name] {
            let (status, text) = checked(&s, &dns_san(&[&name]));
            assert_eq!(status, Status::Fail, "{name}");
            assert!(
                text.ends_with(
                    "isn't a valid DNS name, so it can't satisfy CA's name constraints."
                )
            );
        }
        let ok = format!("{}.good.test", "a".repeat(63));
        assert_eq!(checked(&s, &dns_san(&[&ok])).0, Status::Pass);
    }

    #[test]
    fn email_hosts_cannot_dodge_constraints() {
        let email = |addr: &str| with_san(Some(&[(0x81, addr.as_bytes())]));
        let permitted = state(&[(
            "CA",
            nc(vec![Constraint::Email(".good.test".into())], Vec::new()),
        )]);
        let (status, text) = checked(&permitted, &email("ops@evil.test\0.good.test"));
        assert_eq!(status, Status::Fail);
        assert_eq!(
            text,
            "ops@evil.test\\00.good.test isn't a valid email address, so it can't satisfy CA's name constraints."
        );
        let excluded = state(&[(
            "CA",
            nc(Vec::new(), vec![Constraint::Email("bad.test".into())]),
        )]);
        for addr in [
            "ops@bad.test\0",
            "ops@bad.test ",
            "ops@bad..test",
            "o ps@good.test",
            "o\u{1}ps@good.test",
            "a@bad.test@good.test",
        ] {
            let (status, text) = checked(&excluded, &email(addr));
            assert_eq!(status, Status::Fail, "{addr:?}");
            assert!(
                text.ends_with(
                    "isn't a valid email address, so it can't satisfy CA's name constraints."
                ),
                "{text}"
            );
        }
        assert_eq!(checked(&excluded, &email("ops@good.test")).0, Status::Pass);
    }

    #[test]
    fn uri_authorities_cannot_dodge_constraints() {
        let uri = |u: &str| with_san(Some(&[(0x86, u.as_bytes())]));
        let s = state(&[(
            "CA",
            nc(Vec::new(), vec![Constraint::Uri(".bad.test".into())]),
        )]);
        let ip = "'s host is an IP address, so it can't satisfy CA's name constraints.";
        let malformed = " isn't a well-formed URI, so it can't satisfy CA's name constraints.";
        let bad_host =
            " has a host that isn't a valid DNS name, so it can't satisfy CA's name constraints.";
        for (u, ending) in [
            ("http://192.0.2.1/", ip),
            ("http://[2001:db8::1]/", ip),
            ("http://[2001:db8::1]:8443/", ip),
            ("http://[x].bad.test/", malformed),
            ("http://[::1]x.bad.test/", malformed),
            ("http://x.bad.test\\@good.test/", malformed),
            ("http://good.test\\x.bad.test/", malformed),
            ("http://a@b@good.test/", malformed),
            ("http://a b@good.test/", malformed),
            ("http://a\"b@good.test/", malformed),
            ("http://good.test:8a/", malformed),
            ("ht_tp://good.test/", malformed),
            ("http://x%2Ebad.test/", bad_host),
            ("http://good..test/", bad_host),
        ] {
            let (status, text) = checked(&s, &uri(u));
            assert_eq!(status, Status::Fail, "{u}");
            assert!(text.ends_with(ending), "{u}: {text}");
        }
        for u in [
            "http://good.test/",
            "https://user:pa%20ss@good.test:443/x?y#z",
            "http://good.test",
            "ldap://good.test?x",
        ] {
            assert_eq!(checked(&s, &uri(u)).0, Status::Pass, "{u}");
        }
        assert_eq!(uri_within("http://[2001:db8::1]/", ".bad.test"), None);
        assert_eq!(uri_within("http://192.0.2.1/", ".bad.test"), None);
        assert_eq!(uri_within("http://a.bad.test:1/", ".bad.test"), Some(true));
    }

    #[test]
    fn ipv4_mapped_addresses_meet_ipv4_constraints() {
        let v4 = |a: [u8; 4], m: [u8; 4]| Constraint::Ip {
            addr: a.to_vec(),
            mask: m.to_vec(),
        };
        let net = v4([192, 0, 2, 0], [255, 255, 255, 0]);
        let mapped = |a: [u8; 4]| {
            let mut b = vec![0u8; 10];
            b.extend_from_slice(&[0xff, 0xff]);
            b.extend_from_slice(&a);
            b
        };
        let compatible = |a: [u8; 4]| {
            let mut b = vec![0u8; 12];
            b.extend_from_slice(&a);
            b
        };
        let ip_cert = |b: Vec<u8>| with_san(Some(&[(0x87, &b)]));

        let excluded = state(&[("CA", nc(Vec::new(), vec![net.clone()]))]);
        assert_eq!(
            checked(&excluded, &ip_cert(mapped([192, 0, 2, 5]))),
            (
                Status::Fail,
                "::ffff:192.0.2.5 is in a subtree CA excludes.".to_string()
            )
        );
        // The deprecated IPv4-compatible form is checked against exclusions too.
        assert_eq!(
            checked(&excluded, &ip_cert(compatible([192, 0, 2, 5]))).0,
            Status::Fail
        );
        assert_eq!(
            checked(&excluded, &ip_cert(mapped([198, 51, 100, 1]))).0,
            Status::Pass
        );

        let permitted = state(&[("CA", nc(vec![net], Vec::new()))]);
        assert_eq!(
            checked(&permitted, &ip_cert(mapped([192, 0, 2, 5]))).0,
            Status::Pass
        );
        assert_eq!(
            checked(&permitted, &ip_cert(mapped([198, 51, 100, 1]))),
            (
                Status::Fail,
                "::ffff:198.51.100.1 is outside the names CA permits.".to_string()
            )
        );
        // The compatible form gains nothing from IPv4 permitted subtrees.
        assert_eq!(
            checked(&permitted, &ip_cert(compatible([192, 0, 2, 5]))).0,
            Status::Fail
        );
        // With IPv4 permitted subtrees, a mapped address must be inside them
        // even if an IPv6 subtree of the same CA covers it.
        let both = state(&[(
            "CA",
            nc(
                vec![
                    v4([192, 0, 2, 0], [255, 255, 255, 0]),
                    Constraint::Ip {
                        addr: vec![0; 16],
                        mask: vec![0; 16],
                    },
                ],
                Vec::new(),
            ),
        )]);
        assert_eq!(
            checked(&both, &ip_cert(mapped([198, 51, 100, 1]))).0,
            Status::Fail
        );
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
            "a\\0Ab@example.org isn't a valid email address, so it can't satisfy CA's name constraints."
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

    // ----- fix round 2 -----

    /// The DER of a name with one CN attribute per value.
    fn dn_der(values: &[String]) -> Vec<u8> {
        let rdns: Vec<u8> = values
            .iter()
            .flat_map(|v| {
                let mut atv = der(0x06, &[0x55, 0x04, 0x03]);
                atv.extend(der(0x0c, v.as_bytes()));
                der(0x31, &der(0x30, &atv))
            })
            .collect();
        der(0x30, &rdns)
    }

    /// `depth - 1` shared RDNs, then `last`.
    fn deep(depth: usize, last: &str) -> Vec<String> {
        let mut v: Vec<String> = (1..depth).map(|_| "shared".to_string()).collect();
        v.push(last.to_string());
        v
    }

    #[test]
    fn deep_directory_constraints_are_charged_per_attribute() {
        // The attack shape: excluded subtrees and SAN directoryNames that
        // agree on every RDN but the last, so each pair compares them all.
        let (subtrees, names, depth) = (100, 100, 110);
        let excluded: Vec<Constraint> = (0..subtrees)
            .map(|i| {
                Constraint::Directory(
                    Name::from_der(&dn_der(&deep(depth, &format!("c{i}")))).unwrap(),
                )
            })
            .collect();
        let s = state(&[("CA", nc(Vec::new(), excluded))]);
        let sans: Vec<Vec<u8>> = (0..names)
            .map(|i| dn_der(&deep(depth, &format!("s{i}"))))
            .collect();
        let entries: Vec<(u8, &[u8])> = sans.iter().map(|d| (0xa4, d.as_slice())).collect();
        let c = with_san(Some(&entries));
        let san = c.subject_alt_names().unwrap().unwrap();
        assert_eq!(san.len(), names);
        let mut all = vec![GeneralName::Directory(c.subject.clone())];
        all.extend(san);
        // Every name (the subject too) is charged every subtree's RDNs.
        assert_eq!(s.work(&all), (names + 1) * subtrees * depth);
        assert!(s.work(&all) > MAX_COMPARISONS);
        assert_eq!(
            checked(&s, &c),
            (
                Status::Unsupported,
                "The certificate has too many names to check against the name constraints in force."
                    .to_string()
            )
        );
        // A shallow version of the same shape is checked normally.
        let shallow: Vec<Constraint> = (0..3)
            .map(|i| {
                Constraint::Directory(Name::from_der(&dn_der(&deep(4, &format!("c{i}")))).unwrap())
            })
            .collect();
        let s = state(&[("CA", nc(Vec::new(), shallow))]);
        assert_eq!(s.work(&all[..1]), 3 * 4);
        assert_eq!(checked(&s, &c).0, Status::Pass);
    }

    #[test]
    fn loopback_and_unspecified_are_not_ipv4_compatible() {
        let all_v4 = state(&[(
            "CA",
            nc(
                Vec::new(),
                vec![Constraint::Ip {
                    addr: vec![0; 4],
                    mask: vec![0; 4],
                }],
            ),
        )]);
        let mut loopback = vec![0u8; 16];
        loopback[15] = 1;
        for ip in [loopback, vec![0u8; 16]] {
            let c = with_san(Some(&[(0x87, &ip)]));
            assert_eq!(checked(&all_v4, &c).0, Status::Pass, "{ip:?}");
        }
        let mut compatible = vec![0u8; 12];
        compatible.extend([192, 0, 2, 5]);
        let c = with_san(Some(&[(0x87, &compatible)]));
        assert_eq!(checked(&all_v4, &c).0, Status::Fail);
    }

    #[test]
    fn numeric_uri_hosts_are_ip_literals() {
        let s = state(&[(
            "CA",
            nc(Vec::new(), vec![Constraint::Uri(".bad.test".into())]),
        )]);
        for u in [
            "http://3221225985/",
            "http://192.0.2.1./",
            "http://0xc0.0.2.1/",
            "http://010.0.0.1/",
            "http://good.test.0x/",
        ] {
            let (status, text) = checked(&s, &with_san(Some(&[(0x86, u.as_bytes())])));
            assert_eq!(status, Status::Fail, "{u}");
            assert!(
                text.ends_with(
                    "'s host is an IP address, so it can't satisfy CA's name constraints."
                ),
                "{u}: {text}"
            );
        }
        for u in ["http://good.test/", "http://1a.good.test/", "http://x.0xg/"] {
            assert_eq!(
                checked(&s, &with_san(Some(&[(0x86, u.as_bytes())]))).0,
                Status::Pass,
                "{u}"
            );
        }
    }
}
