//! PEM blocks, with RFC 1421 headers: parse and encode.

use crate::ParseError;
use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

/// One PEM block. It may be an unencrypted private key, so its bytes are
/// wiped when dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBlock {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub der: Zeroizing<Vec<u8>>,
}

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

pub fn is_pem(bytes: &[u8]) -> bool {
    bytes.windows(BEGIN.len()).any(|w| w == BEGIN.as_bytes())
}

fn err(detail: String) -> ParseError {
    ParseError {
        what: "PEM block",
        detail,
    }
}

fn boundary<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.trim()
        .strip_prefix(prefix)
        .and_then(|r| r.strip_suffix(DASHES))
}

pub fn parse_blocks(bytes: &[u8]) -> Result<Vec<PemBlock>, ParseError> {
    // Text that isn't UTF-8 is copied to be read: that copy is wiped too.
    let lossy;
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            lossy = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
            lossy.as_str()
        }
    };
    let mut lines = text.lines();
    let mut blocks = Vec::new();
    while let Some(line) = lines.next() {
        let Some(label) = boundary(line, BEGIN) else {
            continue;
        };
        let mut body: Vec<&str> = Vec::new();
        let mut closed = false;
        for l in lines.by_ref() {
            if let Some(end) = boundary(l, END) {
                if end != label {
                    return Err(err(format!(
                        "the {label} block ends with an END line labelled {end}"
                    )));
                }
                closed = true;
                break;
            }
            body.push(l);
        }
        if !closed {
            return Err(err(format!("the {label} block has no END line")));
        }
        blocks.push(block(label, &body)?);
    }
    Ok(blocks)
}

fn block(label: &str, body: &[&str]) -> Result<PemBlock, ParseError> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let l = body[i];
        if l.trim().is_empty() {
            // The blank line ends the headers; it is not part of the body.
            if !headers.is_empty() {
                i += 1;
            }
            break;
        }
        if l.starts_with([' ', '\t']) && !headers.is_empty() {
            let last = headers.last_mut().expect("checked non-empty");
            last.1.push(' ');
            last.1.push_str(l.trim());
        } else if let Some((name, value)) = l.split_once(':')
            && !name.is_empty()
            && !name.contains(char::is_whitespace)
        {
            headers.push((name.to_string(), value.trim().to_string()));
        } else {
            break;
        }
        i += 1;
    }
    // Sized up front, so neither buffer is reallocated (which would leave
    // unwiped copies).
    let mut b64 = Zeroizing::new(String::with_capacity(
        body[i..].iter().map(|l| l.len()).sum(),
    ));
    b64.extend(
        body[i..]
            .iter()
            .flat_map(|l| l.chars())
            .filter(|c| !c.is_whitespace()),
    );
    let mut der = Zeroizing::new(vec![0u8; b64.len() / 4 * 3 + 3]);
    let len = Base64::decode(b64.as_bytes(), &mut der)
        .map_err(|_| err(format!("the {label} block is not valid Base64")))?
        .len();
    der.truncate(len);
    Ok(PemBlock {
        label: label.to_string(),
        headers,
        der,
    })
}

/// 64-column Base64 with LF line ends and a trailing newline.
pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut out = format!("{BEGIN}{label}{DASHES}\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("Base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("{END}{label}{DASHES}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source;
    use crate::test_util::{fixture, fixture_path};

    #[test]
    fn parses_dek_info_headers() {
        let raw = std::fs::read(fixture_path("m3/rsa2048-dekinfo.key")).unwrap();
        assert!(is_pem(&raw));
        let blocks = parse_blocks(&raw).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "RSA PRIVATE KEY");
        assert_eq!(blocks[0].headers.len(), 2);
        assert_eq!(
            blocks[0].headers[0],
            ("Proc-Type".to_string(), "4,ENCRYPTED".to_string())
        );
        assert_eq!(blocks[0].headers[1].0, "DEK-Info");
        assert!(blocks[0].headers[1].1.starts_with("AES-256-CBC,"));
        assert!(!blocks[0].der.is_empty());
    }

    #[test]
    fn bundle_blocks_match_extract() {
        let raw = std::fs::read(fixture_path("bundle.pem")).unwrap();
        let blocks = parse_blocks(&raw).unwrap();
        assert_eq!(blocks.len(), 4);
        let decoded = fixture("bundle.pem");
        let extracted = source::extract(&decoded);
        assert_eq!(extracted.items.len(), 4);
        for (b, item) in blocks.iter().zip(&extracted.items) {
            assert_eq!(b.label, "CERTIFICATE");
            assert_eq!(*b.der, decoded[item.offset..item.offset + item.len]);
        }
    }

    #[test]
    fn encode_round_trips_in_64_columns() {
        let der: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let text = encode("CERTIFICATE", &der);
        assert!(text.ends_with("-----END CERTIFICATE-----\n"));
        assert!(text.lines().all(|l| l.len() <= 64));
        let blocks = parse_blocks(text.as_bytes()).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(*blocks[0].der, der);
    }

    #[test]
    fn mismatched_end_label_is_an_error() {
        let text = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let e = parse_blocks(text.as_bytes()).unwrap_err();
        assert_eq!(e.what, "PEM block");
    }

    #[test]
    fn bad_base64_names_the_label() {
        let text = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let e = parse_blocks(text.as_bytes()).unwrap_err();
        assert!(e.detail.contains("CERTIFICATE"), "{e}");
    }

    #[test]
    fn crlf_and_surrounding_text_are_fine() {
        let text = "junk\r\n-----BEGIN X-----\r\nAQID\r\n-----END X-----\r\ntrailer\r\n";
        let blocks = parse_blocks(text.as_bytes()).unwrap();
        assert_eq!(*blocks[0].der, [1, 2, 3]);
    }

    /// FW-2: a block may be an unencrypted private key, so its bytes are a
    /// `Zeroizing` buffer (this fails to compile otherwise), decoded without
    /// reallocating.
    #[test]
    fn block_bytes_are_wiped_when_dropped() {
        fn wiped(der: &Zeroizing<Vec<u8>>) -> &Zeroizing<Vec<u8>> {
            der
        }
        let raw = std::fs::read(fixture_path("m3/p256.key")).unwrap();
        let block = parse_blocks(&raw).unwrap().remove(0);
        assert_eq!(block.label, "PRIVATE KEY");
        assert!(crate::privkey::PrivateKey::from_der(wiped(&block.der)).is_ok());
        // Not UTF-8: the lossy copy is wiped too, and the block still reads.
        let mut latin1 = b"\xe9t\xe9\n".to_vec();
        latin1.extend_from_slice(&raw);
        assert_eq!(parse_blocks(&latin1).unwrap()[0].der, block.der);
    }

    #[test]
    fn continuation_header_lines_join() {
        let text = "-----BEGIN X-----\nDEK-Info: AES-256-CBC,\n  00AA\n\nAQID\n-----END X-----\n";
        let blocks = parse_blocks(text.as_bytes()).unwrap();
        assert_eq!(blocks[0].headers[0].1, "AES-256-CBC, 00AA");
        assert_eq!(*blocks[0].der, [1, 2, 3]);
    }
}
