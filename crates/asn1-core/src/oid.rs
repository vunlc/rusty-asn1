//! Object identifier encoding, decoding and the name registry.

use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidError {
    #[error("OID must have at least two arcs")]
    TooFewArcs,
    #[error("first arc must be 0, 1 or 2")]
    BadFirstArc,
    #[error("second arc must be below 40 when the first arc is 0 or 1")]
    BadSecondArc,
    #[error("arc is not a number")]
    NotANumber,
    #[error("arc is too large")]
    ArcTooLarge,
    #[error("OID content is empty")]
    Empty,
    #[error("OID content ends inside an arc")]
    Truncated,
}

/// Decode the content octets of an OBJECT IDENTIFIER to dotted form.
pub fn decode_oid(content: &[u8]) -> Result<String, OidError> {
    if content.is_empty() {
        return Err(OidError::Empty);
    }
    let arcs = decode_arcs(content)?;
    let first = arcs[0];
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut out = format!("{a}.{b}");
    for arc in &arcs[1..] {
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

/// Decode RELATIVE-OID content: plain arcs, no first-two-arc packing.
pub fn decode_relative_oid(content: &[u8]) -> Result<String, OidError> {
    if content.is_empty() {
        return Err(OidError::Empty);
    }
    let arcs = decode_arcs(content)?;
    Ok(arcs
        .iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

/// At most `max` bytes of `content`, cut after the last arc that ends within them, and whether bytes were
/// left out. Content with no arc end in that span is cut at `max` (at least 20 bytes, so it reads as an arc
/// too large rather than a truncated one).
fn bounded(content: &[u8], max: usize) -> (&[u8], bool) {
    if content.len() <= max {
        return (content, false);
    }
    let span = &content[..max.max(20).min(content.len())];
    match span.iter().rposition(|b| b & 0x80 == 0) {
        Some(last) => (&content[..=last], true),
        None => (span, true),
    }
}

/// Like [`decode_oid`], but decodes no more than about `max` content bytes, for previews of huge content.
/// Returns the dotted form and whether arcs were left out.
pub fn decode_oid_prefix(content: &[u8], max: usize) -> Result<(String, bool), OidError> {
    let (shown, more) = bounded(content, max);
    decode_oid(shown).map(|d| (d, more))
}

/// Like [`decode_relative_oid`], but decodes no more than about `max` content bytes.
/// Returns the dotted form and whether arcs were left out.
pub fn decode_relative_oid_prefix(content: &[u8], max: usize) -> Result<(String, bool), OidError> {
    let (shown, more) = bounded(content, max);
    decode_relative_oid(shown).map(|d| (d, more))
}

fn decode_arcs(content: &[u8]) -> Result<Vec<u128>, OidError> {
    let mut arcs = Vec::new();
    let mut cur: u128 = 0;
    let mut open = false;
    for &b in content {
        if cur > (u128::MAX >> 7) {
            return Err(OidError::ArcTooLarge);
        }
        cur = (cur << 7) | u128::from(b & 0x7F);
        if b & 0x80 != 0 {
            open = true;
        } else {
            arcs.push(cur);
            cur = 0;
            open = false;
        }
    }
    if open {
        return Err(OidError::Truncated);
    }
    Ok(arcs)
}

/// Encode a dotted OID to content octets.
pub fn encode_oid(dotted: &str) -> Result<Vec<u8>, OidError> {
    let arcs = dotted
        .trim()
        .split('.')
        .map(|s| s.trim().parse::<u128>().map_err(|_| OidError::NotANumber))
        .collect::<Result<Vec<_>, _>>()?;
    if arcs.len() < 2 {
        return Err(OidError::TooFewArcs);
    }
    if arcs[0] > 2 {
        return Err(OidError::BadFirstArc);
    }
    if arcs[0] < 2 && arcs[1] >= 40 {
        return Err(OidError::BadSecondArc);
    }
    let first = arcs[0] * 40;
    let first = first.checked_add(arcs[1]).ok_or(OidError::ArcTooLarge)?;
    let mut out = Vec::new();
    push_arc(&mut out, first);
    for &arc in &arcs[2..] {
        push_arc(&mut out, arc);
    }
    Ok(out)
}

fn push_arc(out: &mut Vec<u8>, mut v: u128) {
    let mut tmp = [0u8; 19];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    let n = tmp.len() - 1;
    for (k, b) in tmp[i..].iter().enumerate() {
        out.push(if i + k == n { *b } else { *b | 0x80 });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidSource {
    Builtin,
    User,
}

#[derive(Debug, Clone, Default)]
pub struct OidRegistry {
    builtin: BTreeMap<String, String>,
    user: BTreeMap<String, String>,
}

impl OidRegistry {
    pub fn builtin() -> Self {
        let mut builtin = BTreeMap::new();
        for line in include_str!("../../../assets/data/oids.txt").lines() {
            if let Some((dotted, name)) = line.split_once('\t') {
                let (dotted, name) = (dotted.trim(), name.trim());
                if !dotted.is_empty() && !name.is_empty() {
                    builtin.insert(dotted.to_string(), name.to_string());
                }
            }
        }
        Self {
            builtin,
            user: BTreeMap::new(),
        }
    }

    /// User entries win over built-in ones.
    pub fn name(&self, dotted: &str) -> Option<&str> {
        self.user
            .get(dotted)
            .or_else(|| self.builtin.get(dotted))
            .map(String::as_str)
    }

    pub fn set_user(&mut self, dotted: &str, name: &str) -> Result<(), OidError> {
        encode_oid(dotted)?;
        self.user
            .insert(dotted.trim().to_string(), name.to_string());
        Ok(())
    }

    pub fn remove_user(&mut self, dotted: &str) {
        self.user.remove(dotted);
    }

    pub fn user_entries(&self) -> &BTreeMap<String, String> {
        &self.user
    }

    /// Case-insensitive substring match on the dotted form or the name.
    /// User entries come first; built-ins they shadow are skipped.
    pub fn search(&self, query: &str, limit: usize) -> Vec<(String, String, OidSource)> {
        let q = query.to_lowercase();
        let hit = |d: &str, n: &str| d.to_lowercase().contains(&q) || n.to_lowercase().contains(&q);
        let users = self
            .user
            .iter()
            .filter(|(d, n)| hit(d, n))
            .map(|(d, n)| (d.clone(), n.clone(), OidSource::User));
        let builtins = self
            .builtin
            .iter()
            .filter(|(d, n)| !self.user.contains_key(*d) && hit(d, n))
            .map(|(d, n)| (d.clone(), n.clone(), OidSource::Builtin));
        users.chain(builtins).take(limit).collect()
    }

    /// Load user entries from a JSON object. A missing file means no entries.
    pub fn load_user(&mut self, path: &Path) -> std::io::Result<()> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                self.user = serde_json::from_str(&text)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.user.clear();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub fn save_user(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(&self.user)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(path, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip() {
        assert_eq!(decode_oid(&[0x55, 0x04, 0x03]).unwrap(), "2.5.4.3");
        assert_eq!(
            encode_oid("1.2.840.113549.1.1.11").unwrap(),
            hex::decode("2a864886f70d01010b").unwrap()
        );
        assert!(
            encode_oid("3.1").is_err() && encode_oid("1.40").is_err() && encode_oid("1").is_err()
        );
    }

    #[test]
    fn oid_edge_cases() {
        assert_eq!(decode_oid(&[0x88, 0x37]).unwrap(), "2.999");
        assert_eq!(encode_oid("2.999").unwrap(), vec![0x88, 0x37]);
        assert_eq!(encode_oid("0.0").unwrap(), vec![0]);
        assert_eq!(decode_oid(&[0x2a, 0x86]), Err(OidError::Truncated));
        assert_eq!(decode_oid(&[]), Err(OidError::Empty));
        assert_eq!(encode_oid("1.x"), Err(OidError::NotANumber));
        let big = "2.5.340282366920938463463374607431768211455";
        let enc = encode_oid(big).unwrap();
        assert_eq!(decode_oid(&enc).unwrap(), big);
        assert_eq!(decode_relative_oid(&[0x01, 0x82, 0x00]).unwrap(), "1.256");
    }

    #[test]
    fn registry_user_overrides_builtin() {
        let mut r = OidRegistry::builtin();
        assert_eq!(r.name("2.5.4.3"), Some("commonName"));
        r.set_user("2.5.4.3", "CN").unwrap();
        assert_eq!(r.name("2.5.4.3"), Some("CN"));
        assert!(r.set_user("9.9", "bad").is_err());
        r.remove_user("2.5.4.3");
        assert_eq!(r.name("2.5.4.3"), Some("commonName"));
    }

    #[test]
    fn registry_search_and_persistence() {
        let mut r = OidRegistry::builtin();
        let hits = r.search("COMMONNAME", 5);
        assert!(
            hits.iter()
                .any(|h| h.0 == "2.5.4.3" && h.2 == OidSource::Builtin)
        );
        r.set_user("1.2.3.4", "mine").unwrap();
        assert_eq!(
            r.search("mine", 5),
            vec![("1.2.3.4".into(), "mine".into(), OidSource::User)]
        );
        assert!(r.search("", 3).len() == 3);

        let dir = std::env::temp_dir().join(format!("rusty-asn1-oid-{}", std::process::id()));
        let path = dir.join("sub").join("oids.json");
        r.save_user(&path).unwrap();
        let mut r2 = OidRegistry::builtin();
        r2.load_user(&path).unwrap();
        assert_eq!(r2.name("1.2.3.4"), Some("mine"));
        r2.load_user(&dir.join("missing.json")).unwrap();
        assert!(r2.user_entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
