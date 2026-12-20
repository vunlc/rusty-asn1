//! The plain-text validation report, for copying or saving.

use crate::cert::colon_hex;
use crate::name::sanitize_text;
use crate::time;
use crate::validate::{CertReport, Status, ValidationResult};

fn status_word(status: Status) -> &'static str {
    match status {
        Status::Pass => "PASS",
        Status::Fail => "FAIL",
        Status::Unsupported => "UNSUPPORTED",
        Status::NotChecked => "NOT CHECKED",
    }
}

fn role(index: usize, count: usize, report: &CertReport) -> &'static str {
    if report.is_anchor {
        "Trust anchor"
    } else if index == 0 {
        "Leaf"
    } else if index + 1 == count && report.cert.is_self_issued() {
        "Root"
    } else {
        "Intermediate CA"
    }
}

/// The whole result as text, leaf first. Text taken from certificates, and
/// the source and anchor labels (file names, URLs), is escaped; the report
/// ends with a newline. The hostname is shown only for a purpose that
/// checks it.
pub fn to_text(result: &ValidationResult) -> String {
    let host = if result.purpose.uses_hostname() {
        let host = result
            .hostname
            .as_deref()
            .map_or_else(|| "(none)".to_string(), sanitize_text);
        format!("Hostname: {host}\n")
    } else {
        String::new()
    };
    let mut out = format!(
        "Rusty ASN.1 validation report\n\
         Validated at: {}\n\
         Purpose: {}\n\
         {host}\
         Trust anchors: {}\n\
         Result: {}. {}\n",
        time::display(result.time),
        result.purpose.label(),
        sanitize_text(&result.anchors_label),
        result.heading(),
        result.body(),
    );
    let count = result.certs.len();
    for (i, r) in result.certs.iter().enumerate() {
        let c = &r.cert;
        out.push('\n');
        out.push_str(&format!(
            "[{}] {} ({})\n    Subject: {}\n    Issuer: {}\n    SHA-256: {}\n    Source: {}\n",
            i + 1,
            c.display_name(),
            role(i, count, r),
            c.subject.display(),
            c.issuer.display(),
            colon_hex(&c.fingerprint_sha256()),
            sanitize_text(&r.source),
        ));
        for check in &r.checks {
            out.push_str(&format!(
                "    {:<12} {}: {}\n",
                status_word(check.status),
                check.kind.label(),
                check.explanation
            ));
        }
    }
    out
}
