use base64ct::{Base64, Encoding};
use thiserror::Error;

use crate::input::{Decoded, MAX_INPUT_BYTES, decode_base64, decode_hex, decode_pem};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Latin1,
}

impl TextEncoding {
    fn name(self) -> &'static str {
        match self {
            TextEncoding::Utf8 => "UTF-8",
            TextEncoding::Utf16Le => "UTF-16LE",
            TextEncoding::Utf16Be => "UTF-16BE",
            TextEncoding::Latin1 => "Latin-1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryFormat {
    Hex,
    HexSpaced,
    Base64,
    Pem(String),
    Text(TextEncoding),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConvertError {
    #[error("This file is {:.1} MB. Rusty ASN.1 opens files up to 16 MiB.", *.0 as f64 / (1024.0 * 1024.0))]
    TooLarge(usize),
    #[error("These bytes aren't valid {0} text. Choose another encoding or view them as hex.")]
    NotText(&'static str),
    #[error("This isn't valid {0}. Check for missing or extra characters.")]
    Invalid(&'static str),
}

pub fn encode_as(bytes: &[u8], fmt: &BinaryFormat) -> Result<String, ConvertError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(ConvertError::TooLarge(bytes.len()));
    }
    Ok(match fmt {
        BinaryFormat::Hex => hex::encode_upper(bytes),
        BinaryFormat::HexSpaced => bytes
            .chunks(16)
            .map(|line| {
                line.iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n"),
        BinaryFormat::Base64 => Base64::encode_string(bytes),
        BinaryFormat::Pem(label) => {
            let b64 = Base64::encode_string(bytes);
            let mut out = format!("-----BEGIN {label}-----\n");
            for line in b64.as_bytes().chunks(64) {
                // Base64 output is ASCII, so chunk boundaries are char boundaries.
                out.push_str(std::str::from_utf8(line).unwrap_or_default());
                out.push('\n');
            }
            out.push_str(&format!("-----END {label}-----\n"));
            out
        }
        BinaryFormat::Text(enc) => encode_text(bytes, *enc)?,
    })
}

fn encode_text(bytes: &[u8], enc: TextEncoding) -> Result<String, ConvertError> {
    let not_text = || ConvertError::NotText(enc.name());
    match enc {
        TextEncoding::Utf8 => String::from_utf8(bytes.to_vec()).map_err(|_| not_text()),
        TextEncoding::Latin1 => Ok(bytes.iter().map(|&b| char::from(b)).collect()),
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            if !bytes.len().is_multiple_of(2) {
                return Err(not_text());
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| {
                    if enc == TextEncoding::Utf16Le {
                        u16::from_le_bytes([p[0], p[1]])
                    } else {
                        u16::from_be_bytes([p[0], p[1]])
                    }
                })
                .collect();
            String::from_utf16(&units).map_err(|_| not_text())
        }
    }
}

pub fn decode_from(text: &str, fmt: &BinaryFormat) -> Result<Vec<u8>, ConvertError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(ConvertError::TooLarge(text.len()));
    }
    match fmt {
        BinaryFormat::Hex | BinaryFormat::HexSpaced => {
            if text.trim().is_empty() {
                return Ok(Vec::new());
            }
            decode_hex(text)
                .map(|mut b| std::mem::take(&mut *b))
                .ok_or(ConvertError::Invalid("hex"))
        }
        BinaryFormat::Base64 => {
            if text.trim().is_empty() {
                return Ok(Vec::new());
            }
            decode_base64(text)
                .map(|mut b| std::mem::take(&mut *b))
                .ok_or(ConvertError::Invalid("Base64"))
        }
        BinaryFormat::Pem(_) => {
            // Only the first block is used, whatever its label.
            const END: &str = "-----END ";
            let first = text.find(END).and_then(|i| {
                let after = i + END.len();
                text[after..].find("-----").map(|j| &text[..after + j + 5])
            });
            decode_pem(first.unwrap_or(text))
                .map(|d| Decoded::from(d).bytes)
                .map_err(|_| ConvertError::Invalid("PEM"))
        }
        BinaryFormat::Text(enc) => match enc {
            TextEncoding::Utf8 => Ok(text.as_bytes().to_vec()),
            TextEncoding::Utf16Le => Ok(text.encode_utf16().flat_map(u16::to_le_bytes).collect()),
            TextEncoding::Utf16Be => Ok(text.encode_utf16().flat_map(u16::to_be_bytes).collect()),
            TextEncoding::Latin1 => text
                .chars()
                .map(|c| {
                    u8::try_from(u32::from(c)).map_err(|_| ConvertError::Invalid("Latin-1 text"))
                })
                .collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::MAX_INPUT_BYTES;

    fn all_formats() -> Vec<BinaryFormat> {
        vec![
            BinaryFormat::Hex,
            BinaryFormat::HexSpaced,
            BinaryFormat::Base64,
            BinaryFormat::Pem("CERTIFICATE".into()),
            BinaryFormat::Text(TextEncoding::Latin1),
        ]
    }

    #[test]
    fn hex_spaced_wraps_at_16() {
        let s = encode_as(&[0u8; 17], &BinaryFormat::HexSpaced).unwrap();
        assert_eq!(s, format!("{}\n00", ["00"; 16].join(" ")));
    }
    #[test]
    fn pem_roundtrip() {
        let pem = encode_as(
            &[0x30, 3, 2, 1, 1],
            &BinaryFormat::Pem("CERTIFICATE".into()),
        )
        .unwrap();
        assert_eq!(
            pem,
            "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            decode_from(&pem, &BinaryFormat::Pem("CERTIFICATE".into())).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn utf16_text() {
        assert_eq!(
            decode_from("hi", &BinaryFormat::Text(TextEncoding::Utf16Be)).unwrap(),
            vec![0, b'h', 0, b'i']
        );
    }
    #[test]
    fn hex_is_uppercase_unseparated() {
        assert_eq!(
            encode_as(&[0xab, 0x01], &BinaryFormat::Hex).unwrap(),
            "AB01"
        );
        assert_eq!(
            encode_as(&[0xab, 0x01], &BinaryFormat::HexSpaced).unwrap(),
            "AB 01"
        );
    }
    #[test]
    fn roundtrip_every_format() {
        let all: Vec<u8> = (0..=255u8).collect();
        let samples: Vec<&[u8]> = vec![&[], &[0], &[0x30, 3, 2, 1, 1], &all];
        for fmt in all_formats() {
            for s in &samples {
                if s.is_empty() && matches!(fmt, BinaryFormat::Pem(_)) {
                    continue;
                }
                let text = encode_as(s, &fmt).unwrap();
                assert_eq!(decode_from(&text, &fmt).unwrap(), *s, "{fmt:?}");
            }
        }
        for enc in [
            TextEncoding::Utf8,
            TextEncoding::Utf16Le,
            TextEncoding::Utf16Be,
        ] {
            let fmt = BinaryFormat::Text(enc);
            let bytes = decode_from("héllo \u{1F600}", &fmt).unwrap();
            assert_eq!(
                decode_from(&encode_as(&bytes, &fmt).unwrap(), &fmt).unwrap(),
                bytes
            );
        }
    }
    #[test]
    fn empty_input() {
        for fmt in [
            BinaryFormat::Hex,
            BinaryFormat::HexSpaced,
            BinaryFormat::Base64,
            BinaryFormat::Text(TextEncoding::Utf8),
        ] {
            assert_eq!(encode_as(&[], &fmt).unwrap(), "");
            assert_eq!(decode_from("", &fmt).unwrap(), Vec::<u8>::new());
        }
        assert_eq!(
            encode_as(&[], &BinaryFormat::Pem("X".into())).unwrap(),
            "-----BEGIN X-----\n-----END X-----\n"
        );
        assert_eq!(
            decode_from("", &BinaryFormat::Pem("X".into())),
            Err(ConvertError::Invalid("PEM"))
        );
    }
    #[test]
    fn pem_wraps_at_64() {
        let pem = encode_as(&[7u8; 100], &BinaryFormat::Pem("X".into())).unwrap();
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.len(), 5); // BEGIN, 64, 64, 8, END
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 64);
        assert_eq!(lines[3].len(), 8);
        assert!(pem.ends_with("-----END X-----\n"));
    }
    #[test]
    fn pem_decode_takes_first_block_any_label() {
        let t = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
        assert_eq!(
            decode_from(t, &BinaryFormat::Pem("Z".into())).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn lenient_decode() {
        assert_eq!(
            decode_from("30:03:02:01:01", &BinaryFormat::Hex).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
        assert_eq!(
            decode_from("0x30 0x03,02 01\r\n01", &BinaryFormat::HexSpaced).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
        assert_eq!(
            decode_from("MAMC\r\nAQE=\r\n", &BinaryFormat::Base64).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
        let crlf = "-----BEGIN X-----\r\nMAMCAQE=\r\n-----END X-----\r\n";
        assert_eq!(
            decode_from(crlf, &BinaryFormat::Pem("X".into())).unwrap(),
            vec![0x30, 3, 2, 1, 1]
        );
    }
    #[test]
    fn latin1() {
        assert_eq!(
            encode_as(&[0x68, 0xe9], &BinaryFormat::Text(TextEncoding::Latin1)).unwrap(),
            "h\u{e9}"
        );
        assert_eq!(
            decode_from("h\u{e9}", &BinaryFormat::Text(TextEncoding::Latin1)).unwrap(),
            vec![0x68, 0xe9]
        );
    }
    #[test]
    fn error_variants_and_messages() {
        let e = decode_from("zz", &BinaryFormat::Hex).unwrap_err();
        assert_eq!(e, ConvertError::Invalid("hex"));
        assert_eq!(
            e.to_string(),
            "This isn't valid hex. Check for missing or extra characters."
        );
        assert_eq!(
            decode_from("%%", &BinaryFormat::Base64)
                .unwrap_err()
                .to_string(),
            "This isn't valid Base64. Check for missing or extra characters."
        );
        assert_eq!(
            decode_from("nope", &BinaryFormat::Pem("X".into()))
                .unwrap_err()
                .to_string(),
            "This isn't valid PEM. Check for missing or extra characters."
        );
        let e = decode_from("\u{100}", &BinaryFormat::Text(TextEncoding::Latin1)).unwrap_err();
        assert_eq!(e, ConvertError::Invalid("Latin-1 text"));
        assert_eq!(
            e.to_string(),
            "This isn't valid Latin-1 text. Check for missing or extra characters."
        );

        let e = encode_as(&[0xff], &BinaryFormat::Text(TextEncoding::Utf8)).unwrap_err();
        assert_eq!(e, ConvertError::NotText("UTF-8"));
        assert_eq!(
            e.to_string(),
            "These bytes aren't valid UTF-8 text. Choose another encoding or view them as hex."
        );
        assert_eq!(
            encode_as(&[0], &BinaryFormat::Text(TextEncoding::Utf16Le)).unwrap_err(),
            ConvertError::NotText("UTF-16LE")
        );
        assert_eq!(
            encode_as(
                &[0xd8, 0, 0, 0x41],
                &BinaryFormat::Text(TextEncoding::Utf16Be)
            )
            .unwrap_err(),
            ConvertError::NotText("UTF-16BE")
        );
    }
    #[test]
    fn too_large() {
        let e = encode_as(&vec![0u8; MAX_INPUT_BYTES + 1], &BinaryFormat::Hex).unwrap_err();
        assert_eq!(e, ConvertError::TooLarge(MAX_INPUT_BYTES + 1));
        assert_eq!(
            ConvertError::TooLarge(20 * 1024 * 1024).to_string(),
            "This file is 20.0 MB. Rusty ASN.1 opens files up to 16 MiB."
        );
        let big = "0".repeat(MAX_INPUT_BYTES + 1);
        assert!(matches!(
            decode_from(&big, &BinaryFormat::Hex),
            Err(ConvertError::TooLarge(_))
        ));
    }
}
