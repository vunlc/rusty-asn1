//! Input decoding: turns file bytes or pasted text into raw DER bytes.

use base64ct::{Base64, Encoding};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Der,
    Pem,
    Base64,
    Hex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub bytes: Vec<u8>,
    pub format: InputFormat,
    pub pem_labels: Vec<String>,
}

/// `Decoded` for input that may be a private key: its bytes are wiped when
/// dropped, as is every buffer used to decode them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretDecoded {
    pub bytes: Zeroizing<Vec<u8>>,
    pub format: InputFormat,
    pub pem_labels: Vec<String>,
}

impl From<SecretDecoded> for Decoded {
    /// Moves the bytes out, without a copy; they are no longer wiped.
    fn from(mut d: SecretDecoded) -> Decoded {
        Decoded {
            bytes: std::mem::take(&mut *d.bytes),
            format: d.format,
            pem_labels: d.pem_labels,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InputError {
    #[error("This file is {:.1} MB. Rusty ASN.1 opens files up to 16 MiB.", *.0 as f64 / (1024.0 * 1024.0))]
    TooLarge(usize),
    #[error("There is nothing to decode.")]
    Empty,
    #[error("This doesn't look like DER, PEM, Base64 or hex.")]
    NotRecognised,
}

/// Decodes file bytes: DER as-is, otherwise as text (PEM, hex, Base64).
pub fn decode_input(raw: &[u8]) -> Result<Decoded, InputError> {
    decode_input_secret(raw).map(Decoded::from)
}

/// `decode_input` for bytes that may be a private key: the result, and every
/// copy made on the way, is wiped when dropped.
pub fn decode_input_secret(raw: &[u8]) -> Result<SecretDecoded, InputError> {
    if raw.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge(raw.len()));
    }
    if raw.is_empty() {
        return Err(InputError::Empty);
    }
    // Text first: a BOM, or valid UTF-8, that decodes as PEM/hex/Base64 is
    // text even when its ASCII bytes happen to parse as ASN.1.
    let utf16;
    let text = match utf16_text(raw) {
        Some(t) => {
            utf16 = t;
            utf16.as_ref().map(|t| t.as_str())
        }
        // UTF-8, with or without a BOM (`decode_text` drops it).
        None => std::str::from_utf8(raw).ok(),
    };
    let mut text_err = InputError::NotRecognised;
    if let Some(t) = text {
        match decode_text_secret(t) {
            Ok(d) => return Ok(d),
            Err(e) => text_err = e,
        }
    }
    if crate::parse::is_plausible_der(raw) {
        return Ok(SecretDecoded {
            bytes: Zeroizing::new(raw.to_vec()),
            format: InputFormat::Der,
            pem_labels: Vec::new(),
        });
    }
    Err(text_err)
}

/// Decodes UTF-16 (either endianness) text announced by a BOM. `None` when
/// there is no UTF-16 BOM; `Some(None)` when the text is invalid.
fn utf16_text(raw: &[u8]) -> Option<Option<Zeroizing<String>>> {
    let (body, le) = match raw {
        [0xff, 0xfe, body @ ..] if !body.is_empty() => (body, true),
        [0xfe, 0xff, body @ ..] if !body.is_empty() => (body, false),
        _ => return None,
    };
    if !body.len().is_multiple_of(2) {
        return Some(None);
    }
    let units = body.as_chunks::<2>().0.iter().map(|c| {
        if le {
            u16::from_le_bytes(*c)
        } else {
            u16::from_be_bytes(*c)
        }
    });
    // A UTF-16 unit is at most 3 bytes of UTF-8, so the text never grows
    // past this (which would leave unwiped copies).
    let mut text = Zeroizing::new(String::with_capacity(body.len() / 2 * 3));
    for c in char::decode_utf16(units) {
        match c {
            Ok(c) => text.push(c),
            Err(_) => return Some(None),
        }
    }
    Some(Some(text))
}

/// Decodes pasted text (PEM, hex or Base64); never treats input as DER.
pub fn decode_text(text: &str) -> Result<Decoded, InputError> {
    decode_text_secret(text).map(Decoded::from)
}

/// `decode_text` for text that may be a private key, as
/// `decode_input_secret`.
pub fn decode_text_secret(text: &str) -> Result<SecretDecoded, InputError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge(text.len()));
    }
    if text.trim().is_empty() {
        return Err(InputError::Empty);
    }
    if text.contains("-----BEGIN ") {
        return decode_pem(text);
    }
    if let Some(bytes) = decode_hex(text) {
        return Ok(SecretDecoded {
            bytes,
            format: InputFormat::Hex,
            pem_labels: Vec::new(),
        });
    }
    if let Some(bytes) = decode_base64(text) {
        return Ok(SecretDecoded {
            bytes,
            format: InputFormat::Base64,
            pem_labels: Vec::new(),
        });
    }
    Err(InputError::NotRecognised)
}

pub(crate) fn decode_pem(text: &str) -> Result<SecretDecoded, InputError> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const DASHES: &str = "-----";
    // Every block decodes to at most 3/4 of its text: room for all of them.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 4 * 3 + 3));
    let mut labels = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let label_end = after.find(DASHES).ok_or(InputError::NotRecognised)?;
        let label = after[..label_end].trim().to_string();
        let body_start = &after[label_end + DASHES.len()..];
        let body_end = body_start.find(END).ok_or(InputError::NotRecognised)?;
        let body = &body_start[..body_end];
        bytes.extend_from_slice(&decode_base64(body).ok_or(InputError::NotRecognised)?);
        labels.push(label);
        let tail = &body_start[body_end + END.len()..];
        rest = tail.find(DASHES).map_or("", |i| &tail[i + DASHES.len()..]);
    }
    if labels.is_empty() {
        return Err(InputError::NotRecognised);
    }
    Ok(SecretDecoded {
        bytes,
        format: InputFormat::Pem,
        pem_labels: labels,
    })
}

/// Hex digits, with whitespace, `:` or `,` between bytes and optional `0x`
/// prefixes. The buffers are sized up front and wiped when dropped.
pub(crate) fn decode_hex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
    // Split on separators so `0x` prefixes can be dropped per token.
    for token in text.split(|c: char| c.is_whitespace() || c == ':' || c == ',') {
        let token = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        cleaned.push_str(token);
    }
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0u8; cleaned.len() / 2]);
    hex::decode_to_slice(cleaned.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}

/// Base64 with any whitespace. The buffers are sized up front and wiped
/// when dropped.
pub(crate) fn decode_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
    cleaned.extend(text.chars().filter(|c| !c.is_whitespace()));
    if cleaned.is_empty() {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0u8; cleaned.len() / 4 * 3 + 3]);
    let len = Base64::decode(cleaned.as_bytes(), &mut bytes).ok()?.len();
    bytes.truncate(len);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_text_hex_with_whitespace() {
        assert_eq!(
            decode_text("30 03\r\n02\t01 01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn decode_text_hex_with_colons_and_prefixes() {
        assert_eq!(
            decode_text("30:03:02:01:01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
        assert_eq!(
            decode_text("0x30, 0x03, 0x02, 0x01, 0x01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn decode_text_strips_bom() {
        assert_eq!(
            decode_text("\u{feff}30 03 02 01 01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn decode_input_utf16_with_bom() {
        let le: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("30 03 02 01 01".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode_input(&le).unwrap().bytes, vec![0x30, 3, 2, 1, 1]);
        let be: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain("30 03 02 01 01".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        assert_eq!(decode_input(&be).unwrap().bytes, vec![0x30, 3, 2, 1, 1]);
        assert_eq!(
            decode_input(b"\xef\xbb\xbf30 03 02 01 01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn decode_text_bare_base64() {
        let d = decode_text("MAMCAQE=").unwrap();
        assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1]);
        assert!(matches!(d.format, InputFormat::Base64));
    }
    #[test]
    fn decode_text_pem_crlf() {
        let d =
            decode_text("-----BEGIN CERTIFICATE-----\r\nMAMCAQE=\r\n-----END CERTIFICATE-----\r\n")
                .unwrap();
        assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1]);
        assert_eq!(d.pem_labels, vec!["CERTIFICATE".to_string()]);
    }
    #[test]
    fn decode_text_multiple_pem_blocks_concatenate() {
        let t = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
        let d = decode_text(t).unwrap();
        assert_eq!(d.bytes, vec![0x30, 3, 2, 1, 1, 0x30, 3, 2, 1, 2]);
        assert_eq!(d.pem_labels, vec!["A".to_string(), "B".to_string()]);
    }
    #[test]
    fn decode_text_rejects_invalid() {
        for bad in ["0Z", "123", "%%invalid%%", "   "] {
            assert!(decode_text(bad).is_err(), "{bad}");
        }
    }
    /// FW-2: the secret variants are `Zeroizing` (this fails to compile
    /// otherwise) and decode exactly as the plain ones do.
    #[test]
    fn secret_decoding_matches_and_is_wiped() {
        let pem = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
        let utf16: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("30 03 02 01 01".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let inputs: [&[u8]; 7] = [
            pem.as_bytes(),
            b"30 03 02 01 01",
            b"0x30, 0x03, 0x02, 0x01, 0x01",
            b"MAMCAQE=",
            &[0x30, 3, 2, 1, 1],
            &utf16,
            b"\xef\xbb\xbf30 03 02 01 01",
        ];
        for raw in inputs {
            let secret = decode_input_secret(raw).unwrap();
            let bytes: &Zeroizing<Vec<u8>> = &secret.bytes;
            let plain = decode_input(raw).unwrap();
            assert_eq!(**bytes, plain.bytes, "{raw:?}");
            assert_eq!(secret.format, plain.format);
            assert_eq!(secret.pem_labels, plain.pem_labels);
        }
        for bad in [&b"MAMCAQ"[..], b"30 0", &[0xff, 0xfe, 0x00, 0xd8], b""] {
            assert_eq!(
                decode_input_secret(bad).err(),
                decode_input(bad).err(),
                "{bad:?}"
            );
        }
        let text: Zeroizing<Vec<u8>> = decode_text_secret("02 01 2a").unwrap().bytes;
        assert_eq!(*text, [2, 1, 0x2a]);
    }

    #[test]
    fn decode_input_rejects_oversize() {
        let big = vec![0u8; MAX_INPUT_BYTES + 1];
        assert!(matches!(decode_input(&big), Err(InputError::TooLarge(_))));
    }
    #[test]
    fn too_large_message() {
        let e = InputError::TooLarge(20 * 1024 * 1024);
        assert_eq!(
            e.to_string(),
            "This file is 20.0 MB. Rusty ASN.1 opens files up to 16 MiB."
        );
    }
    #[test]
    fn decode_input_falls_back_to_text() {
        assert_eq!(
            decode_input(b"30 03 02 01 01").unwrap().bytes,
            vec![0x30, 3, 2, 1, 1]
        );
        assert_eq!(decode_input(&[0xff, 0xfe]), Err(InputError::NotRecognised));
    }
    #[test]
    fn text_that_parses_as_asn1_is_still_text() {
        // Found by brute force: these ASCII bytes parse as error-free DER covering the input.
        let pem = "-----BEGIN X-----\nHLSUcfKQX40M\n-----END X-----\n";
        assert!(crate::parse::is_plausible_der(pem.as_bytes()));
        let d = decode_input(pem.as_bytes()).unwrap();
        assert_eq!(d.format, InputFormat::Pem);
    }
    #[test]
    fn truncated_der_still_opens() {
        let d = decode_input(&[0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x01, 0xff, 0x80]).unwrap();
        assert_eq!(d.format, InputFormat::Der);
        let t = crate::parse::parse(&d.bytes).unwrap();
        assert!(
            t.node(t.roots[0])
                .error
                .as_deref()
                .unwrap()
                .starts_with("Declares ")
        );
    }
    #[test]
    fn binary_non_asn1_is_not_recognised() {
        assert_eq!(
            decode_input(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"),
            Err(InputError::NotRecognised)
        );
        assert_eq!(
            decode_input(&[
                0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01
            ]),
            Err(InputError::NotRecognised)
        );
    }
    #[test]
    fn ordinary_non_asn1_files_are_not_recognised() {
        assert_eq!(
            decode_input(b"{\n  \"a\": 1\n}\n"),
            Err(InputError::NotRecognised)
        );
        let prose = b"The quick brown fox jumps over the lazy dog, and then it wanders off into the forest to look for lunch.";
        assert_eq!(decode_input(prose), Err(InputError::NotRecognised));
        let mut elf = vec![
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0x3e, 0, 1, 0, 0, 0,
        ];
        elf.extend([0x40, 0x10, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0]);
        elf.extend([0u8; 24]);
        elf.extend([0x40, 0, 0x38, 0, 0x0d, 0, 0x40, 0, 0x1e, 0, 0x1d, 0]);
        elf.extend(b"\x55\x48\x89\xe5\xb8\x01\x00\x00\x00\x5d\xc3".repeat(20));
        assert_eq!(decode_input(&elf), Err(InputError::NotRecognised));
    }
}
