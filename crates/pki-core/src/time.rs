//! UTCTime and GeneralizedTime as UTC instants (years 1950 to 9999).

use crate::{ParseError, der_util::Tlv};
use chrono::{DateTime, NaiveDate, Utc};

fn err(detail: &str) -> ParseError {
    ParseError {
        what: "time",
        detail: detail.to_string(),
    }
}

fn digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s.iter().fold(0u32, |a, &b| a * 10 + u32::from(b - b'0')))
}

/// `fields` is `[year, month, day, hour, minute]` followed by an optional seconds slice.
fn build(year: i32, rest: &[u8], with_seconds: bool) -> Result<DateTime<Utc>, ParseError> {
    let bad = || err("it has a date or time field that is out of range");
    let field = |i: usize| digits(rest.get(i * 2..i * 2 + 2).unwrap_or(&[])).ok_or_else(bad);
    let (mo, d, h, mi) = (field(0)?, field(1)?, field(2)?, field(3)?);
    let s = if with_seconds { field(4)? } else { 0 };
    NaiveDate::from_ymd_opt(year, mo, d)
        .and_then(|date| date.and_hms_opt(h, mi, s))
        .map(|n| n.and_utc())
        .ok_or_else(bad)
}

pub fn parse_utc_time(content: &[u8]) -> Result<DateTime<Utc>, ParseError> {
    let body = content
        .strip_suffix(b"Z")
        .ok_or_else(|| err("it does not end in Z (UTC)"))?;
    let with_seconds = match body.len() {
        10 => false,
        12 => true,
        _ => return Err(err("it is not in the form YYMMDDHHMM[SS]Z")),
    };
    let yy = digits(&body[..2]).ok_or_else(|| err("it has a non-digit year"))?;
    let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
    build(year as i32, &body[2..], with_seconds)
}

pub fn parse_generalized_time(content: &[u8]) -> Result<DateTime<Utc>, ParseError> {
    let body = content
        .strip_suffix(b"Z")
        .ok_or_else(|| err("it does not end in Z (UTC)"))?;
    let (main, frac) = match body.iter().position(|&b| b == b'.') {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    if main.len() != 14 {
        return Err(err("it is not in the form YYYYMMDDHHMMSS[.f]Z"));
    }
    if let Some(f) = frac
        && (f.is_empty() || !f.iter().all(u8::is_ascii_digit))
    {
        return Err(err("it has an invalid fraction of a second"));
    }
    let year = digits(&main[..4]).ok_or_else(|| err("it has a non-digit year"))?;
    build(year as i32, &main[4..], true)
}

pub fn read_time(tlv: &Tlv) -> Result<DateTime<Utc>, ParseError> {
    match tlv.tag {
        0x17 => parse_utc_time(tlv.value),
        0x18 => parse_generalized_time(tlv.value),
        _ => Err(err("a UTCTime or GeneralizedTime was expected")),
    }
}

pub fn display(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_time_pivot() {
        assert_eq!(
            display(parse_utc_time(b"500101120100Z").unwrap()),
            "1950-01-01 12:01:00 UTC"
        );
        assert_eq!(
            display(parse_utc_time(b"491231235959Z").unwrap()),
            "2049-12-31 23:59:59 UTC"
        );
    }

    #[test]
    fn utc_time_without_seconds_and_rejections() {
        assert_eq!(
            display(parse_utc_time(b"2606011230Z").unwrap()),
            "2026-06-01 12:30:00 UTC"
        );
        for bad in [
            &b"260601123000+0100"[..],
            b"260601123000",
            b"261301123000Z",
            b"26060112300Z",
            b"2606011230+Z",
            b"",
        ] {
            assert!(parse_utc_time(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn generalized_time_fraction_and_rejections() {
        assert_eq!(
            display(parse_generalized_time(b"20500101120100.123Z").unwrap()),
            "2050-01-01 12:01:00 UTC"
        );
        for bad in [
            &b"20500101120100+0100"[..],
            b"2050010112",
            b"20501301000000Z",
            b"20500101120100.Z",
            b"20500230000000Z",
            b"20500101250000Z",
        ] {
            assert!(parse_generalized_time(bad).is_err());
        }
    }

    #[test]
    fn read_time_dispatches_on_tag() {
        use crate::der_util::DerReader;
        let mut r = DerReader::new(b"\x17\x0d500101120100Z");
        assert!(read_time(&r.read().unwrap()).is_ok());
        let mut r = DerReader::new(b"\x18\x0f20500101120100Z");
        assert!(read_time(&r.read().unwrap()).is_ok());
        let mut r = DerReader::new(b"\x04\x01a");
        assert!(read_time(&r.read().unwrap()).is_err());
    }
}
