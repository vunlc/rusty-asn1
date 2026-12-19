//! One-line value previews for tree rows.

use crate::oid::{OidRegistry, decode_oid_prefix, decode_relative_oid_prefix};
use crate::tag::TagClass;
use crate::tree::{NodeId, Tree};
use chrono::{NaiveDate, NaiveDateTime};
use num_bigint::BigInt;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewOptions {
    pub integer_as_hex: bool,
    pub iso_dates: bool,
    /// Show every primitive as raw content hex.
    pub raw_hex: bool,
    pub max_preview_bytes: usize,
}

impl Default for ViewOptions {
    fn default() -> Self {
        Self {
            integer_as_hex: false,
            iso_dates: false,
            raw_hex: false,
            max_preview_bytes: 256,
        }
    }
}

/// Longest INTEGER/ENUMERATED content converted to a number for preview.
const MAX_NUMBER_BYTES: usize = 64;

fn hex_upper(bytes: &[u8], max: usize) -> String {
    let shown = &bytes[..bytes.len().min(max)];
    let mut s = hex::encode_upper(shown);
    if shown.len() < bytes.len() {
        s.push('…');
    }
    s
}

/// Cap `s` at `max` bytes on a char boundary; `more` forces the ellipsis
/// when the caller already dropped input.
fn truncate_text(s: String, max: usize, more: bool) -> String {
    if s.len() <= max {
        return if more { format!("{s}…") } else { s };
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

pub fn preview(
    tree: &Tree,
    bytes: &[u8],
    id: NodeId,
    oids: &OidRegistry,
    opts: &ViewOptions,
) -> String {
    let node = tree.node(id);
    if let Some(err) = &node.error {
        return err.clone();
    }
    if node.tag.constructed {
        return String::new();
    }
    let end = node.content_end.min(bytes.len());
    let start = node.content_start.min(end);
    let c = &bytes[start..end];
    let max = opts.max_preview_bytes;

    let universal = node.tag.class == TagClass::Universal;
    let number = node.tag.number;

    if universal && number == 5 {
        return String::new();
    }
    if node.encapsulated {
        let n = if universal && number == 3 {
            c.len().saturating_sub(1)
        } else {
            c.len()
        };
        return format!("({n} bytes) encapsulated");
    }
    if opts.raw_hex {
        return hex_upper(c, max);
    }
    if !universal {
        return octets(c, max);
    }
    match number {
        1 => match c.first() {
            None => "(no value)".into(),
            Some(0) => "false".into(),
            Some(_) => "true".into(),
        },
        2 | 10 => {
            if c.is_empty() {
                "(no value)".into()
            } else if c.len() > MAX_NUMBER_BYTES {
                format!("({} bytes) {}", c.len(), hex_upper(c, max))
            } else if opts.integer_as_hex {
                format!("0x{}", hex_upper(c, max))
            } else {
                BigInt::from_signed_bytes_be(c).to_string()
            }
        }
        3 => match c.split_first() {
            None => "(no value)".into(),
            Some((unused, rest)) => format!("({unused} unused bits) {}", hex_upper(rest, max)),
        },
        4 => octets(c, max),
        // Only a bounded prefix is decoded: a crafted file can hold megabytes of arcs.
        6 => match decode_oid_prefix(c, max) {
            Ok((d, true)) => format!("{d}…"),
            Ok((d, false)) => match oids.name(&d) {
                Some(n) => format!("{d} {n}"),
                None => d,
            },
            Err(e) => e.to_string(),
        },
        13 => match decode_relative_oid_prefix(c, max) {
            Ok((d, true)) => format!("{d}…"),
            Ok((d, false)) => d,
            Err(e) => e.to_string(),
        },
        12 => {
            let cap = max.saturating_add(3).min(c.len());
            truncate_text(
                String::from_utf8_lossy(&c[..cap]).into_owned(),
                max,
                cap < c.len(),
            )
        }
        30 => {
            let cap = max.saturating_mul(2).saturating_add(2).min(c.len());
            truncate_text(
                char::decode_utf16(
                    c[..cap]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| u16::from_be_bytes([p[0], p[1]])),
                )
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect(),
                max,
                cap < c.len(),
            )
        }
        28 => {
            let cap = max.saturating_mul(4).min(c.len());
            truncate_text(
                c[..cap]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|p| {
                        char::from_u32(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
                            .unwrap_or('\u{FFFD}')
                    })
                    .collect(),
                max,
                cap < c.len(),
            )
        }
        7 | 18..=22 | 25..=27 => latin1(c, max),
        23 | 24 => {
            // Valid times are short; longer content is shown as bounded raw text.
            if c.len() <= 64 {
                let text: String = c.iter().map(|&b| b as char).collect();
                if let Some(s) = parse_time(&text, number == 23, opts.iso_dates) {
                    return s;
                }
            }
            latin1(c, max)
        }
        _ => octets(c, max),
    }
}

fn latin1(c: &[u8], max: usize) -> String {
    let cap = max.min(c.len());
    truncate_text(
        c[..cap].iter().map(|&b| b as char).collect(),
        max,
        cap < c.len(),
    )
}

fn octets(c: &[u8], max: usize) -> String {
    // Only the bytes that would be shown decide whether they are shown as text.
    let shown = &c[..max.min(c.len())];
    let printable = !shown.is_empty()
        && shown
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b == b'\t');
    if printable {
        latin1(c, max)
    } else {
        format!("({} bytes) {}", c.len(), hex_upper(c, max))
    }
}

fn parse_time(s: &str, utc_time: bool, iso: bool) -> Option<String> {
    let s = s.strip_suffix('Z')?;
    let (main, frac) = match s.split_once('.') {
        Some((m, f)) if !utc_time => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (m, Some(f))
        }
        Some(_) => return None,
        None => (s, None),
    };
    if !main.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ylen = if utc_time { 2 } else { 4 };
    let rest = main.len().checked_sub(ylen)?;
    if rest != 8 && rest != 10 {
        return None;
    }
    if frac.is_some() && rest != 10 {
        return None;
    }
    let n = |a: usize, b: usize| main[a..b].parse::<u32>().ok();
    let mut year = n(0, ylen)? as i32;
    if utc_time {
        year += if year < 50 { 2000 } else { 1900 };
    }
    let o = ylen;
    let sec = if rest == 10 { n(o + 8, o + 10)? } else { 0 };
    let dt: NaiveDateTime = NaiveDate::from_ymd_opt(year, n(o, o + 2)?, n(o + 2, o + 4)?)?
        .and_hms_opt(n(o + 4, o + 6)?, n(o + 6, o + 8)?, sec)?;
    let f = frac.map(|f| format!(".{f}")).unwrap_or_default();
    Some(if iso {
        format!("{}{f}Z", dt.format("%Y-%m-%dT%H:%M:%S"))
    } else {
        format!("{}{f} UTC", dt.format("%Y-%m-%d %H:%M:%S"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid::OidError;

    fn run(h: &str, id: NodeId, v: &ViewOptions) -> String {
        let o = OidRegistry::builtin();
        let b = crate::input::decode_text(h).unwrap().bytes;
        let t = crate::parse::parse(&b).unwrap();
        preview(&t, &b, id, &o, v)
    }

    #[test]
    fn previews() {
        let v = ViewOptions::default();
        let p = |h: &str| run(h, 0, &v);
        assert_eq!(p("02 01 2A"), "42");
        assert_eq!(p("02 01 FF"), "-1");
        assert_eq!(p("01 01 FF"), "true");
        assert_eq!(p("01 00"), "(no value)");
        assert_eq!(p("06 03 55 04 03"), "2.5.4.3 commonName");
        assert_eq!(
            p("17 0D 32 36 30 31 30 31 30 30 30 30 30 30 5A"),
            "2026-01-01 00:00:00 UTC"
        );
        assert_eq!(p("0C 02 68 69"), "hi");
        assert_eq!(p("04 02 00 FF"), "(2 bytes) 00FF");
        assert_eq!(p("03 02 07 80"), "(7 unused bits) 80");
    }

    #[test]
    fn integer_hex_and_iso_dates() {
        let v = ViewOptions {
            integer_as_hex: true,
            iso_dates: true,
            ..Default::default()
        };
        let h = "30 12 02 01 2A 17 0D 32 36 30 31 30 31 30 30 30 30 30 30 5A";
        assert_eq!(run(h, 1, &v), "0x2A");
        assert_eq!(run(h, 2, &v), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn wide_strings() {
        let v = ViewOptions::default();
        assert_eq!(run("1E 04 00 68 00 69", 0, &v), "hi");
        assert_eq!(run("1C 08 00 00 00 68 00 01 F6 00", 0, &v), "h\u{1F600}");
        assert_eq!(run("16 02 E9 41", 0, &v), "\u{E9}A");
    }

    #[test]
    fn times() {
        let v = ViewOptions::default();
        assert_eq!(
            run("17 0B 35 30 30 31 30 31 30 30 30 30 5A", 0, &v),
            "1950-01-01 00:00:00 UTC"
        );
        let g = "18 11 32 30 32 36 30 31 30 31 30 30 30 30 30 30 2E 35 5A";
        assert_eq!(run(g, 0, &v), "2026-01-01 00:00:00.5 UTC");
        // month 13: raw text
        assert_eq!(
            run("17 0B 32 36 31 33 30 31 30 30 30 30 5A", 0, &v),
            "2613010000Z"
        );
        // not ending in Z: raw text
        assert_eq!(run("17 04 61 62 63 64", 0, &v), "abcd");
    }

    #[test]
    fn octet_and_bit_strings() {
        let v = ViewOptions::default();
        assert_eq!(run("04 03 61 62 63", 0, &v), "abc");
        assert_eq!(run("04 04 30 02 05 00", 0, &v), "(4 bytes) encapsulated");
        assert_eq!(
            run("03 06 00 30 03 02 01 05", 0, &v),
            "(5 bytes) encapsulated"
        );
        assert_eq!(run("05 00", 0, &v), "");
        assert_eq!(run("30 03 02 01 01", 0, &v), "");
    }

    #[test]
    fn raw_hex_and_truncation() {
        let raw = ViewOptions {
            raw_hex: true,
            ..Default::default()
        };
        assert_eq!(run("02 01 2A", 0, &raw), "2A");
        let small = ViewOptions {
            max_preview_bytes: 3,
            ..Default::default()
        };
        assert_eq!(run("0C 05 61 62 63 64 65", 0, &small), "abc…");
        assert_eq!(run("04 05 00 01 02 03 04", 0, &small), "(5 bytes) 000102…");
        assert_eq!(run("0C 03 61 62 63", 0, &small), "abc");
        assert_eq!(run("0C 05 C3 A9 C3 A9 41", 0, &small), "é…");
    }

    fn long_content(tag: u8, n: usize, fill: u8) -> String {
        // Length form 0x83 + 3 length bytes.
        let mut s = format!(
            "{tag:02X} 83 {:02X} {:02X} {:02X}",
            n >> 16,
            (n >> 8) & 0xFF,
            n & 0xFF
        );
        for _ in 0..n {
            s.push_str(&format!(" {fill:02X}"));
        }
        s
    }

    #[test]
    fn huge_integers_are_bounded() {
        let v = ViewOptions::default();
        let p = |n: usize| {
            let mut s = String::from("02");
            s.push_str(&long_content(0x02, n, 0x01)[2..]);
            run(&s, 0, &v)
        };
        assert!(!p(64).starts_with('('));
        assert_eq!(
            p(65),
            format!(
                "(65 bytes) {}",
                "01".repeat(65).chars().take(512).collect::<String>()
            )
        );
        let big = p(1 << 20);
        assert!(big.starts_with("(1048576 bytes) "));
        assert!(big.ends_with('…'));
        let hexv = ViewOptions {
            integer_as_hex: true,
            ..Default::default()
        };
        assert!(run(&long_content(0x02, 65, 1), 0, &hexv).starts_with("(65 bytes) "));
    }

    #[test]
    fn huge_strings_are_bounded() {
        let v = ViewOptions::default();
        for tag in [0x0C, 0x16, 0x1E, 0x1C] {
            let s = run(&long_content(tag, 1 << 20, 0x41), 0, &v);
            assert!(s.ends_with('…'), "tag {tag:x}");
            assert!(s.len() <= 256 + 3 + 3, "tag {tag:x}");
        }
        let s = run(&long_content(0x0C, 1 << 20, 0x41), 0, &v);
        assert_eq!(s.chars().count(), 257);
    }

    /// One element with `n` content bytes: `first` then `fill`.
    fn huge(tag: u8, n: usize, first: &[u8], fill: u8) -> (Vec<u8>, Tree) {
        let mut b = vec![tag, 0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        b.extend_from_slice(first);
        b.resize(5 + n, fill);
        let t = crate::parse::parse(&b).unwrap();
        (b, t)
    }

    #[test]
    fn huge_oids_are_bounded() {
        let v = ViewOptions::default();
        let o = OidRegistry::builtin();
        for (tag, want) in [(0x06, "1.2.3.1.1"), (0x0D, "42.3.1.1")] {
            let (b, t) = huge(tag, 15 << 20, &[0x2A, 0x03], 0x01);
            let started = std::time::Instant::now();
            let s = preview(&t, &b, 0, &o, &v);
            let elapsed = started.elapsed();
            assert!(s.starts_with(want), "{}", &s[..s.len().min(80)]);
            assert!(s.ends_with('…'), "{}", s.len());
            assert!(s.len() <= 4 * v.max_preview_bytes, "{} bytes", s.len());
            assert!(elapsed.as_millis() < 50, "took {elapsed:?}");
        }
        // A short OID is shown whole, with its name.
        let (b, t) = huge(0x06, 3, &[0x55, 0x04, 0x03], 0);
        assert_eq!(preview(&t, &b, 0, &o, &v), "2.5.4.3 commonName");
        // An arc too large to show is reported, not decoded at length.
        let (b, t) = huge(0x06, 1 << 20, &[], 0xFF);
        assert_eq!(
            preview(&t, &b, 0, &o, &v),
            OidError::ArcTooLarge.to_string()
        );
    }

    #[test]
    fn huge_octets_check_only_what_they_show() {
        let v = ViewOptions::default();
        let o = OidRegistry::builtin();
        let (b, t) = huge(0x04, 15 << 20, &[], b'A');
        let started = std::time::Instant::now();
        let s = preview(&t, &b, 0, &o, &v);
        assert!(
            started.elapsed().as_millis() < 50,
            "{:?}",
            started.elapsed()
        );
        assert!(s.starts_with("AAAA") && s.ends_with('…'), "{}", s.len());
    }

    #[test]
    fn malformed_and_truncated() {
        let v = ViewOptions::default();
        let o = OidRegistry::builtin();
        let b = crate::input::decode_text("04 05 41 42").unwrap().bytes;
        if let Ok(t) = crate::parse::parse(&b) {
            let s = preview(&t, &b, 0, &o, &v);
            match &t.node(0).error {
                Some(e) => assert_eq!(&s, e),
                None => assert_eq!(s, "AB"),
            }
        }
        let b = crate::input::decode_text("30 03 02 01").unwrap().bytes;
        let t = crate::parse::parse(&b).unwrap();
        for id in t.preorder() {
            let _ = preview(&t, &b, id, &o, &v);
        }
    }
}
