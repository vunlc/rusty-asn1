//! OpenSSL `asn1parse`-style and certutil-style text dumps of a parsed tree.

use crate::oid::{OidRegistry, decode_oid};
use crate::tag::TagClass;
use crate::tree::{Node, Tree};

/// Indentation is capped so deeply nested input cannot amplify the dump size.
const MAX_INDENT_LEVELS: usize = 64;
const CERTUTIL_HEADER_PAD: usize = 48;
const CERTUTIL_CONTENT_PAD: usize = 64;

fn hex_lower(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Pad with spaces to `width`; a line already that long gets a single space.
fn pad_to(line: &mut String, width: usize) {
    let n = line.chars().count();
    let pad = if n >= width { 1 } else { width - n };
    line.extend(std::iter::repeat_n(' ', pad));
}

fn content<'a>(node: &Node, bytes: &'a [u8]) -> &'a [u8] {
    let end = node.content_end.min(bytes.len());
    bytes.get(node.content_start..end).unwrap_or(&[])
}

fn is_universal(node: &Node, number: u32) -> bool {
    node.tag.class == TagClass::Universal && node.tag.number == number
}

/// Universal string and time types whose content is shown as text.
fn is_text_type(node: &Node) -> bool {
    node.tag.class == TagClass::Universal
        && matches!(node.tag.number, 12 | 18..=20 | 22..=24 | 26..=28 | 30)
}

/// Invisible, format and bidi characters that could spoof dump text.
fn is_spoofing(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}')
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || is_spoofing(c) {
                '.'
            } else {
                c
            }
        })
        .collect()
}

fn decode_text_value(node: &Node, c: &[u8]) -> String {
    let s = match node.tag.number {
        30 => {
            let units: Vec<u16> = c
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_be_bytes(*p))
                .collect();
            String::from_utf16_lossy(&units)
        }
        28 => c
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| char::from_u32(u32::from_be_bytes(*p)).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        _ => String::from_utf8_lossy(c).into_owned(),
    };
    sanitize(&s)
}

fn openssl_name(node: &Node) -> String {
    let n = node.tag.number;
    match node.tag.class {
        TagClass::Context => format!("cont [ {n} ]"),
        TagClass::Application => format!("appl [ {n} ]"),
        TagClass::Private => format!("priv [ {n} ]"),
        TagClass::Universal => match n {
            1 => "BOOLEAN",
            2 => "INTEGER",
            3 => "BIT STRING",
            4 => "OCTET STRING",
            5 => "NULL",
            6 => "OBJECT",
            10 => "ENUMERATED",
            12 => "UTF8STRING",
            16 => "SEQUENCE",
            17 => "SET",
            18 => "NUMERICSTRING",
            19 => "PRINTABLESTRING",
            20 => "T61STRING",
            22 => "IA5STRING",
            23 => "UTCTIME",
            24 => "GENERALIZEDTIME",
            26 => "VISIBLESTRING",
            27 => "GENERALSTRING",
            28 => "UNIVERSALSTRING",
            30 => "BMPSTRING",
            _ => return format!("<ASN1 {n}>"),
        }
        .to_string(),
    }
}

fn certutil_name(node: &Node) -> String {
    let n = node.tag.number;
    match node.tag.class {
        TagClass::Context => format!("[{n}]"),
        TagClass::Application => format!("APPLICATION[{n}]"),
        TagClass::Private => format!("PRIVATE[{n}]"),
        TagClass::Universal => match n {
            1 => "BOOLEAN",
            2 => "INTEGER",
            3 => "BIT_STRING",
            4 => "OCTET_STRING",
            5 => "NULL",
            6 => "OBJECT_ID",
            10 => "ENUMERATED",
            12 => "UTF8_STRING",
            16 => "SEQUENCE",
            17 => "SET",
            18 => "NUMERIC_STRING",
            19 => "PRINTABLE_STRING",
            20 => "T61_STRING",
            22 => "IA5_STRING",
            23 => "UTC_TIME",
            24 => "GENERALIZED_TIME",
            26 => "VISIBLE_STRING",
            27 => "GENERAL_STRING",
            28 => "UNIVERSAL_STRING",
            30 => "BMP_STRING",
            _ => return format!("UNIVERSAL[{n}]"),
        }
        .to_string(),
    }
}

pub fn dump_openssl(tree: &Tree, bytes: &[u8], oids: &OidRegistry) -> String {
    let mut out = String::new();
    for id in tree.preorder() {
        let node = tree.node(id);
        let len = if node.indefinite {
            "inf ".to_string()
        } else {
            format!("{:>4}", node.content_len())
        };
        let kind = if node.tag.constructed { "cons" } else { "prim" };
        let mut line = format!(
            "{:>5}:d={:<2} hl={} l={} {}: {:<18}",
            node.start,
            node.depth,
            node.header_len(),
            len,
            kind,
            openssl_name(node)
        );
        if !node.tag.constructed && !node.encapsulated {
            let c = content(node, bytes);
            if is_universal(node, 2) || is_universal(node, 10) {
                line.push(':');
                line.push_str(&hex_upper(c));
            } else if is_universal(node, 1) {
                line.push(':');
                if let Some(b) = c.first() {
                    line.push_str(&b.to_string());
                }
            } else if is_universal(node, 6) {
                line.push(':');
                match decode_oid(c) {
                    Ok(dotted) => line.push_str(oids.name(&dotted).unwrap_or(&dotted)),
                    Err(_) => line.push_str(&hex_upper(c)),
                }
            } else if is_text_type(node) {
                line.push(':');
                line.push_str(&decode_text_value(node, c));
            } else if is_universal(node, 4) {
                line.push_str("[HEX DUMP]:");
                line.push_str(&hex_upper(c));
            }
        }
        if let Some(e) = &node.error {
            line.push_str(&format!(" [error: {e}]"));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub fn dump_certutil(tree: &Tree, bytes: &[u8], oids: &OidRegistry) -> String {
    let mut out = String::new();
    for id in tree.preorder() {
        let node = tree.node(id);
        let depth = node.depth as usize;
        let indent = "   ".repeat(depth.min(MAX_INDENT_LEVELS));
        let header = bytes.get(node.start..node.content_start).unwrap_or(&[]);
        let mut line = format!("{:04x}: {}{}", node.start, indent, hex_lower(header));
        pad_to(&mut line, CERTUTIL_HEADER_PAD);
        line.push_str(&format!(
            "; {} ({:x} Bytes)",
            certutil_name(node),
            node.content_len()
        ));
        if let Some(e) = &node.error {
            line.push_str(&format!(" [error: {e}]"));
        }
        out.push_str(&line);
        out.push('\n');

        let c = content(node, bytes);
        if node.tag.constructed || node.encapsulated || c.is_empty() {
            continue;
        }
        let bar = if depth == 0 {
            ""
        } else if tree.next_sibling(id).is_some() {
            "|  "
        } else {
            "   "
        };
        let plain = is_universal(node, 1)
            || is_universal(node, 2)
            || is_universal(node, 10)
            || is_universal(node, 6);
        for (i, chunk) in c.chunks(16).enumerate() {
            let mut l = format!(
                "{:04x}: {}{}{}",
                node.content_start + 16 * i,
                indent,
                bar,
                hex_lower(chunk)
            );
            if !plain {
                pad_to(&mut l, CERTUTIL_CONTENT_PAD);
                l.push_str("; ");
                l.extend(chunk.iter().map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                }));
            }
            out.push_str(&l);
            out.push('\n');
        }
        let prefix = format!("{}{}{}", " ".repeat(6), indent, bar);
        if is_universal(node, 6) {
            if let Ok(dotted) = decode_oid(c) {
                let mut l = format!("{prefix}   ; {dotted}");
                if let Some(name) = oids.name(&dotted) {
                    l.push(' ');
                    l.push_str(name);
                }
                out.push_str(&l);
                out.push('\n');
            }
        } else if is_text_type(node) {
            out.push_str(&format!(
                "{prefix}   ; \"{}\"\n",
                decode_text_value(node, c)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump_both(hex: &str) -> (String, String) {
        let b = crate::input::decode_text(hex).unwrap().bytes;
        let t = crate::parse::parse(&b).unwrap();
        let r = OidRegistry::builtin();
        (dump_openssl(&t, &b, &r), dump_certutil(&t, &b, &r))
    }

    fn fixture() -> (Tree, Vec<u8>) {
        let b = crate::input::decode_text("30 0c 02 01 2a 06 03 55 04 03 0c 02 68 69")
            .unwrap()
            .bytes;
        (crate::parse::parse(&b).unwrap(), b)
    }

    #[test]
    fn openssl_format() {
        let (t, b) = fixture();
        assert_eq!(
            dump_openssl(&t, &b, &OidRegistry::builtin()),
            "    0:d=0  hl=2 l=  12 cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim: INTEGER           :2A\n    5:d=1  hl=2 l=   3 prim: OBJECT            :commonName\n   10:d=1  hl=2 l=   2 prim: UTF8STRING        :hi\n"
        );
    }

    #[test]
    fn certutil_format() {
        let (t, b) = fixture();
        assert_eq!(
            dump_certutil(&t, &b, &OidRegistry::builtin()),
            "0000: 30 0c                                     ; SEQUENCE (c Bytes)\n0002:    02 01                                  ; INTEGER (1 Bytes)\n0004:    |  2a\n0005:    06 03                                  ; OBJECT_ID (3 Bytes)\n0007:    |  55 04 03\n         |     ; 2.5.4.3 commonName\n000a:    0c 02                                  ; UTF8_STRING (2 Bytes)\n000c:       68 69                                               ; hi\n               ; \"hi\"\n"
        );
    }

    #[test]
    fn indefinite_shows_inf() {
        let b = crate::input::decode_text("30 80 05 00 00 00")
            .unwrap()
            .bytes;
        assert!(
            dump_openssl(
                &crate::parse::parse(&b).unwrap(),
                &b,
                &OidRegistry::builtin()
            )
            .contains("l=inf ")
        );
    }

    #[test]
    fn context_tag_names() {
        let (o, c) = dump_both("a0 03 02 01 05");
        assert!(o.contains("cons: cont [ 0 ]"), "{o}");
        assert!(c.contains("; [0] (3 Bytes)"), "{c}");
        let (o, c) = dump_both("41 01 00");
        assert!(o.contains("prim: appl [ 1 ]"), "{o}");
        assert!(c.contains("; APPLICATION[1] (1 Bytes)"), "{c}");
    }

    #[test]
    fn encapsulated_octet_string() {
        let (o, c) = dump_both("04 05 30 03 02 01 01");
        let lines: Vec<&str> = o.lines().collect();
        assert_eq!(lines.len(), 3, "{o}");
        assert_eq!(lines[0], "    0:d=0  hl=2 l=   5 prim: OCTET STRING      ");
        assert!(
            lines[1].starts_with("    2:d=1  hl=2 l=   3 cons: SEQUENCE"),
            "{o}"
        );
        assert!(!c.contains("30 03 02 01 01"), "{c}");
        assert!(c.contains("0002:    30 03"), "{c}");
    }

    #[test]
    fn boolean_and_unknown_oid() {
        let (o, _) = dump_both("30 0b 01 01 ff 06 06 2a 03 04 05 06 07");
        assert!(o.contains("prim: BOOLEAN           :255\n"), "{o}");
        assert!(
            o.contains("prim: OBJECT            :1.2.3.4.5.6.7\n"),
            "{o}"
        );
        let (_, c) = dump_both("06 06 2a 03 04 05 06 07");
        assert!(c.contains("; 1.2.3.4.5.6.7\n"), "{c}");
    }

    #[test]
    fn certutil_long_content_two_chunks() {
        let (_, c) = dump_both("04 11 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 41");
        assert!(
            c.contains(
                "0002: 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f           ; ................\n"
            ),
            "{c}"
        );
        assert!(c.contains("0012: 41 "), "{c}");
        assert!(c.contains("; A\n"), "{c}");
    }

    #[test]
    fn bar_for_non_last_child() {
        let (_, c) = dump_both("30 06 02 01 01 02 01 02");
        assert!(c.contains("0004:    |  01\n"), "{c}");
        assert!(c.contains("0007:       02\n"), "{c}");
    }

    #[test]
    fn never_panics_on_samples_and_prefixes() {
        let r = OidRegistry::builtin();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/samples");
        for entry in std::fs::read_dir(dir).unwrap() {
            let raw = std::fs::read(entry.unwrap().path()).unwrap();
            let Ok(d) = crate::input::decode_input(&raw) else {
                continue;
            };
            if let Ok(t) = crate::parse::parse(&d.bytes) {
                let _ = dump_openssl(&t, &d.bytes, &r);
                let _ = dump_certutil(&t, &d.bytes, &r);
            }
        }
        let der = crate::input::decode_input(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../assets/samples/X509.cer"
            ))
            .unwrap(),
        )
        .unwrap()
        .bytes;
        for n in 0..der.len().min(400) {
            if let Ok(t) = crate::parse::parse(&der[..n]) {
                let _ = dump_openssl(&t, &der[..n], &r);
                let _ = dump_certutil(&t, &der[..n], &r);
            }
        }
    }

    #[test]
    fn deep_nesting_indent_is_capped() {
        let mut b = vec![0x05, 0x00];
        for _ in 0..199 {
            let mut w = vec![0x30];
            w.extend(crate::encode::encode_length(b.len()));
            w.extend(b);
            b = w;
        }
        let t = crate::parse::parse(&b).unwrap();
        let r = OidRegistry::builtin();
        let c = dump_certutil(&t, &b, &r);
        assert!(
            c.lines().all(|l| l.chars().count() <= 64 * 3 + 120),
            "line too long"
        );
        assert!(dump_openssl(&t, &b, &r).contains("d=199"));
    }

    #[test]
    fn sanitize_replaces_bidi_and_format_chars() {
        let (o, c) = dump_both("0c 08 61 e2 80 ae e2 80 8b 62");
        assert!(o.contains(":a..b\n"), "{o}");
        assert!(c.contains("; \"a..b\"\n"), "{c}");
    }

    #[test]
    fn control_chars_and_error_suffix() {
        let (o, _) = dump_both("0c 03 61 0a 62");
        assert!(o.contains(":a.b\n"), "{o}");
        let b = crate::input::decode_text("30 05 01").unwrap().bytes;
        let t = crate::parse::parse(&b).unwrap();
        let r = OidRegistry::builtin();
        for d in [dump_openssl(&t, &b, &r), dump_certutil(&t, &b, &r)] {
            assert!(d.lines().any(|l| l.contains(" [error: ")), "{d}");
        }
    }
}
