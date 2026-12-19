//! Recursive-descent parser for ASN.1 module notation.
//!
//! The module body is first split into assignments by locating each top-level
//! `::=` and walking back to the assignment's head; only type assignments are
//! then parsed, so value, object and class assignments are skipped cleanly.

use super::ast::*;
use super::lexer::{Tok, Token, lex};
use crate::tag::{Tag, TagClass};

/// Deepest allowed nesting of types within types.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("Line {line}: {message}")]
pub struct SchemaError {
    pub line: usize,
    pub message: String,
}

/// Parses the first module in `text`; anything after its `END` is ignored.
pub fn parse_module(text: &str) -> Result<Module, SchemaError> {
    let toks = lex(text)?;
    let eof_line = toks.last().map_or(1, |t| t.line);
    let mut p = Parser {
        toks: &toks,
        pos: 0,
        eof_line,
    };

    let name = p.expect_ident("module name")?;
    if *p.peek() == Tok::LBrace {
        p.skip_balanced()?;
    }
    p.expect_keyword("DEFINITIONS")?;
    let mut tagging = TaggingDefault::Explicit;
    if let Tok::Ident(s) = p.peek() {
        let t = match s.as_str() {
            "EXPLICIT" => Some(TaggingDefault::Explicit),
            "IMPLICIT" => Some(TaggingDefault::Implicit),
            "AUTOMATIC" => Some(TaggingDefault::Automatic),
            _ => None,
        };
        if let Some(t) = t {
            tagging = t;
            p.pos += 1;
            p.expect_keyword("TAGS")?;
        }
    }
    if p.is_keyword("EXTENSIBILITY") {
        p.pos += 1;
        p.expect_keyword("IMPLIED")?;
    }
    p.expect(&Tok::Assign, "`::=`")?;
    p.expect_keyword("BEGIN")?;

    let body_start = p.pos;
    let body_end = find_end(&toks, body_start)?;
    let body = &toks[body_start..body_end];
    let end_line = toks[body_end].line;

    let mut types = Vec::new();
    for seg in split_assignments(body, end_line)? {
        if let Segment::Type { name, rhs, line } = seg {
            let mut tp = Parser {
                toks: rhs,
                pos: 0,
                eof_line: line,
            };
            let ty = tp.parse_type(0)?;
            if tp.pos < rhs.len() {
                return Err(tp.err("unexpected token after type"));
            }
            types.push((name, ty));
        }
    }
    Ok(Module {
        name,
        tagging,
        types,
    })
}

/// Index of the first top-level `END`, verifying that brackets balance.
fn find_end(toks: &[Token], start: usize) -> Result<usize, SchemaError> {
    let mut stack: Vec<Tok> = Vec::new();
    for (i, t) in toks.iter().enumerate().skip(start) {
        let bad = |what: &str| SchemaError {
            line: t.line,
            message: what.into(),
        };
        match &t.tok {
            Tok::LBrace => stack.push(Tok::RBrace),
            Tok::LParen => stack.push(Tok::RParen),
            Tok::LBracket => stack.push(Tok::RBracket),
            Tok::RBrace | Tok::RParen | Tok::RBracket => {
                if stack.pop().as_ref() != Some(&t.tok) {
                    return Err(bad("unbalanced bracket"));
                }
            }
            Tok::Ident(s) if s == "END" && stack.is_empty() => return Ok(i),
            _ => {}
        }
    }
    let line = toks.last().map_or(1, |t| t.line);
    let message = if stack.is_empty() {
        "missing END"
    } else {
        "unbalanced bracket"
    };
    Err(SchemaError {
        line,
        message: message.into(),
    })
}

enum Segment<'a> {
    Type {
        name: String,
        rhs: &'a [Token],
        line: usize,
    },
    Skipped,
}

fn is_upper_start(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_uppercase())
}

fn is_lower_start(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
}

fn ident(t: &Token) -> Option<&str> {
    match &t.tok {
        Tok::Ident(s) => Some(s),
        _ => None,
    }
}

/// Splits the module body into assignments, classifying each as a type
/// assignment (kept) or a value, object or class assignment (skipped).
fn split_assignments(body: &[Token], end_line: usize) -> Result<Vec<Segment<'_>>, SchemaError> {
    // IMPORTS and EXPORTS clauses run to a semicolon.
    let mut start = 0;
    while body
        .get(start)
        .and_then(ident)
        .is_some_and(|s| s == "IMPORTS" || s == "EXPORTS")
    {
        let semi = body[start..]
            .iter()
            .position(|t| t.tok == Tok::Semi)
            .ok_or(SchemaError {
                line: body[start].line,
                message: "IMPORTS/EXPORTS clause has no `;`".into(),
            })?;
        start += semi + 1;
    }

    let mut assigns = Vec::new();
    let mut depth = 0usize;
    for (i, t) in body.iter().enumerate().skip(start) {
        match t.tok {
            Tok::LBrace | Tok::LParen | Tok::LBracket => depth += 1,
            Tok::RBrace | Tok::RParen | Tok::RBracket => depth = depth.saturating_sub(1),
            Tok::Assign if depth == 0 => assigns.push(i),
            _ => {}
        }
    }

    // (head start, assignment index, type name if this is a type assignment)
    let mut heads: Vec<(usize, usize, Option<String>)> = Vec::new();
    for (k, &a) in assigns.iter().enumerate() {
        let lower_bound = if k == 0 { start } else { assigns[k - 1] + 1 };
        let line = body[a].line;
        let malformed = || SchemaError {
            line,
            message: "malformed assignment".into(),
        };
        if a == lower_bound {
            return Err(malformed());
        }
        let value_like = match body.get(a + 1).map(|t| &t.tok) {
            Some(Tok::LBrace | Tok::Number(_) | Tok::Str) => true,
            Some(Tok::Ident(s)) => is_lower_start(s) || s == "TRUE" || s == "FALSE",
            _ => false,
        };
        if body[a - 1].tok == Tok::RBrace {
            // Parameterised type assignment `Name {Param} ::= Type`.
            let mut depth = 0usize;
            let open = (lower_bound..a)
                .rev()
                .find(|&i| {
                    match body[i].tok {
                        Tok::RBrace => depth += 1,
                        Tok::LBrace => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .ok_or_else(malformed)?;
            let name = open
                .checked_sub(1)
                .filter(|&n| n >= lower_bound)
                .and_then(|n| ident(&body[n]));
            match name {
                // `value Type {Param} ::= value`
                Some(n) if is_upper_start(n) && value_like => {
                    if open < lower_bound + 2 {
                        return Err(malformed());
                    }
                    heads.push((open - 2, a, None));
                }
                Some(n) if is_upper_start(n) => heads.push((open - 1, a, Some(n.to_string()))),
                _ => return Err(malformed()),
            }
            continue;
        }
        let t1 = ident(&body[a - 1]).ok_or_else(malformed)?;
        if value_like || matches!(t1, "STRING" | "IDENTIFIER") {
            // `name Type ::= value`; the type may be two words.
            let t2 = if a >= lower_bound + 2 {
                ident(&body[a - 2])
            } else {
                None
            };
            let three_words = matches!(
                (t2, t1),
                (Some("OBJECT"), "IDENTIFIER") | (Some("BIT" | "OCTET" | "CHARACTER"), "STRING")
            );
            let len = if three_words { 3 } else { 2 };
            if a < lower_bound + len {
                return Err(malformed());
            }
            heads.push((a - len, a, None));
        } else if is_upper_start(t1) {
            heads.push((a - 1, a, Some(t1.to_string())));
        } else {
            return Err(malformed());
        }
    }

    let mut out = Vec::new();
    for (k, (_, a, name)) in heads.iter().enumerate() {
        let rhs_end = heads.get(k + 1).map_or(body.len(), |h| h.0);
        match name {
            Some(name) => {
                let line = body.get(*a).map_or(end_line, |t| t.line);
                let rhs = &body[a + 1..rhs_end];
                // Class definitions are not types.
                if rhs
                    .first()
                    .and_then(ident)
                    .is_some_and(|s| matches!(s, "CLASS" | "TYPE-IDENTIFIER" | "ABSTRACT-SYNTAX"))
                {
                    out.push(Segment::Skipped);
                } else {
                    out.push(Segment::Type {
                        name: name.clone(),
                        rhs,
                        line,
                    });
                }
            }
            None => out.push(Segment::Skipped),
        }
    }
    Ok(out)
}

/// Universal tag for a built-in type keyword that is a single word.
fn builtin_tag(name: &str) -> Option<Tag> {
    let number = match name {
        "BOOLEAN" => 1,
        "INTEGER" => 2,
        "NULL" => 5,
        "ObjectDescriptor" => 7,
        "EXTERNAL" => 8,
        "REAL" => 9,
        "ENUMERATED" => 10,
        "UTF8String" => 12,
        "RELATIVE-OID" => 13,
        "TIME" => 14,
        "NumericString" => 18,
        "PrintableString" => 19,
        "T61String" | "TeletexString" => 20,
        "VideotexString" => 21,
        "IA5String" => 22,
        "UTCTime" => 23,
        "GeneralizedTime" => 24,
        "GraphicString" => 25,
        "VisibleString" => 26,
        "GeneralString" => 27,
        "UniversalString" => 28,
        "BMPString" => 30,
        "DATE" => 31,
        "TIME-OF-DAY" => 32,
        "DATE-TIME" => 33,
        "DURATION" => 34,
        _ => return None,
    };
    Some(universal(number))
}

fn universal(number: u32) -> Tag {
    Tag {
        class: TagClass::Universal,
        constructed: false,
        number,
    }
}

struct Parser<'a> {
    toks: &'a [Token],
    pos: usize,
    eof_line: usize,
}

impl Parser<'_> {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).map_or(&Tok::Eof, |t| &t.tok)
    }

    fn peek_at(&self, n: usize) -> &Tok {
        self.toks.get(self.pos + n).map_or(&Tok::Eof, |t| &t.tok)
    }

    fn line(&self) -> usize {
        self.toks.get(self.pos).map_or(self.eof_line, |t| t.line)
    }

    fn err(&self, message: &str) -> SchemaError {
        SchemaError {
            line: self.line(),
            message: message.into(),
        }
    }

    fn is_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Tok::Ident(s) if s == kw)
    }

    fn expect(&mut self, tok: &Tok, what: &str) -> Result<(), SchemaError> {
        if self.peek() == tok {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected {what}")))
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<(), SchemaError> {
        if self.is_keyword(kw) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected {kw}")))
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<String, SchemaError> {
        if let Tok::Ident(s) = self.peek() {
            let s = s.clone();
            self.pos += 1;
            Ok(s)
        } else {
            Err(self.err(&format!("expected {what}")))
        }
    }

    /// Skips a bracketed group starting at the current opening token.
    fn skip_balanced(&mut self) -> Result<(), SchemaError> {
        let mut depth = 0usize;
        loop {
            match self.peek() {
                Tok::LBrace | Tok::LParen | Tok::LBracket => depth += 1,
                Tok::RBrace | Tok::RParen | Tok::RBracket => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        self.pos += 1;
                        return Ok(());
                    }
                }
                Tok::Eof => return Err(self.err("unbalanced bracket")),
                _ => {}
            }
            self.pos += 1;
        }
    }

    /// Skips `( … )` constraints, which carry no structure we need.
    fn skip_constraints(&mut self) -> Result<(), SchemaError> {
        while *self.peek() == Tok::LParen {
            self.skip_balanced()?;
        }
        Ok(())
    }

    /// Skips a DEFAULT value up to (not including) the next `,` or closing bracket.
    fn skip_value(&mut self) -> Result<(), SchemaError> {
        let mut depth = 0usize;
        loop {
            match self.peek() {
                Tok::Eof => return Err(self.err("unterminated DEFAULT value")),
                Tok::LBrace | Tok::LParen | Tok::LBracket => depth += 1,
                Tok::RBrace | Tok::RParen | Tok::RBracket => {
                    if depth == 0 {
                        return Ok(());
                    }
                    depth -= 1;
                }
                Tok::Comma if depth == 0 => return Ok(()),
                _ => {}
            }
            self.pos += 1;
        }
    }

    fn parse_type(&mut self, depth: usize) -> Result<Type, SchemaError> {
        if depth > MAX_DEPTH {
            return Err(self.err("types nested too deeply"));
        }
        let ty = match self.peek().clone() {
            Tok::LBracket => self.parse_tagged(depth)?,
            Tok::Ident(name) => {
                self.pos += 1;
                self.parse_named(&name, depth)?
            }
            _ => return Err(self.err("expected a type")),
        };
        self.skip_constraints()?;
        Ok(ty)
    }

    fn parse_tagged(&mut self, depth: usize) -> Result<Type, SchemaError> {
        self.pos += 1; // `[`
        let mut class = TagClass::Context;
        if let Tok::Ident(s) = self.peek() {
            class = match s.as_str() {
                "APPLICATION" => TagClass::Application,
                "PRIVATE" => TagClass::Private,
                "UNIVERSAL" => TagClass::Universal,
                _ => return Err(self.err("unknown tag class")),
            };
            self.pos += 1;
        }
        let number = match self.peek() {
            Tok::Number(n) => n
                .parse::<u32>()
                .map_err(|_| self.err("invalid tag number"))?,
            _ => return Err(self.err("expected tag number")),
        };
        self.pos += 1;
        self.expect(&Tok::RBracket, "`]`")?;
        let mode = if self.is_keyword("IMPLICIT") {
            self.pos += 1;
            Some(TagMode::Implicit)
        } else if self.is_keyword("EXPLICIT") {
            self.pos += 1;
            Some(TagMode::Explicit)
        } else {
            None
        };
        let inner = Box::new(self.parse_type(depth + 1)?);
        Ok(Type::Tagged {
            class,
            number,
            mode,
            inner,
        })
    }

    fn parse_named(&mut self, name: &str, depth: usize) -> Result<Type, SchemaError> {
        match name {
            "SEQUENCE" | "SET" => {
                let is_seq = name == "SEQUENCE";
                if *self.peek() == Tok::LBrace {
                    let fields = self.parse_fields(depth)?;
                    return Ok(if is_seq {
                        Type::Sequence(fields)
                    } else {
                        Type::Set(fields)
                    });
                }
                while self.is_keyword("SIZE") || *self.peek() == Tok::LParen {
                    if self.is_keyword("SIZE") {
                        self.pos += 1;
                    }
                    if *self.peek() != Tok::LParen {
                        return Err(self.err("expected `(` after SIZE"));
                    }
                    self.skip_balanced()?;
                }
                self.expect_keyword("OF")?;
                // `SEQUENCE OF name Type` carries an optional element name.
                if matches!(self.peek(), Tok::Ident(s) if is_lower_start(s)) {
                    self.pos += 1;
                }
                let inner = Box::new(self.parse_type(depth + 1)?);
                Ok(if is_seq {
                    Type::SequenceOf(inner)
                } else {
                    Type::SetOf(inner)
                })
            }
            "CHOICE" => {
                if *self.peek() != Tok::LBrace {
                    return Err(self.err("expected `{` after CHOICE"));
                }
                Ok(Type::Choice(self.parse_fields(depth)?))
            }
            "ANY" => {
                if self.is_keyword("DEFINED") {
                    self.pos += 1;
                    self.expect_keyword("BY")?;
                    self.expect_ident("identifier after DEFINED BY")?;
                }
                Ok(Type::Any)
            }
            "BIT" | "OCTET" | "OBJECT" | "EMBEDDED" | "CHARACTER" => {
                let (second, number) = match name {
                    "BIT" => ("STRING", 3),
                    "OCTET" => ("STRING", 4),
                    "OBJECT" => ("IDENTIFIER", 6),
                    "EMBEDDED" => ("PDV", 11),
                    _ => ("STRING", 29),
                };
                self.expect_keyword(second)?;
                if *self.peek() == Tok::LBrace {
                    self.skip_balanced()?; // named bits
                }
                Ok(Type::Builtin(universal(number)))
            }
            "INTEGER" | "ENUMERATED" => {
                if *self.peek() == Tok::LBrace {
                    self.skip_balanced()?; // named numbers or enumeration items
                }
                Ok(Type::Builtin(
                    builtin_tag(name).unwrap_or_else(|| universal(2)),
                ))
            }
            _ => {
                if let Some(tag) = builtin_tag(name) {
                    return Ok(Type::Builtin(tag));
                }
                if !name.starts_with(|c: char| c.is_ascii_uppercase()) {
                    return Err(self.err("expected a type"));
                }
                // `Module.Type` or `CLASS.&field`.
                let mut target = name.to_string();
                let mut open = false;
                while *self.peek() == Tok::Dot {
                    let Tok::Ident(next) = self.peek_at(1).clone() else {
                        return Err(self.err("expected identifier after `.`"));
                    };
                    self.pos += 2;
                    open = next.starts_with('&');
                    target = next;
                }
                if open {
                    if *self.peek() == Tok::LBrace {
                        self.skip_balanced()?;
                    }
                    return Ok(Type::Any);
                }
                if *self.peek() == Tok::LBrace {
                    // Parameterised reference such as `Name{Param}`.
                    self.skip_balanced()?;
                    return Ok(Type::Any);
                }
                if matches!(
                    target.as_str(),
                    "TYPE-IDENTIFIER" | "ABSTRACT-SYNTAX" | "INSTANCE"
                ) {
                    return Ok(Type::Any);
                }
                Ok(Type::Reference(target))
            }
        }
    }

    /// Parses `{ field, field, … }` for SEQUENCE, SET and CHOICE.
    fn parse_fields(&mut self, depth: usize) -> Result<Vec<Field>, SchemaError> {
        self.pos += 1; // `{`
        let mut fields = Vec::new();
        loop {
            match self.peek() {
                Tok::RBrace => {
                    self.pos += 1;
                    return Ok(fields);
                }
                Tok::Comma | Tok::Ellipsis => self.pos += 1,
                // `[[ 2: … ]]` extension addition groups.
                Tok::LBracket if *self.peek_at(1) == Tok::LBracket => {
                    self.pos += 2;
                    if matches!(self.peek(), Tok::Number(_)) && *self.peek_at(1) == Tok::Colon {
                        self.pos += 2;
                    }
                }
                Tok::RBracket if *self.peek_at(1) == Tok::RBracket => self.pos += 2,
                Tok::Ident(s)
                    if s == "COMPONENTS"
                        && matches!(self.peek_at(1), Tok::Ident(o) if o == "OF") =>
                {
                    self.pos += 2;
                    self.parse_type(depth + 1)?;
                    self.expect_separator()?;
                }
                // Some bundled files use capitalised field names (`Y INTEGER`).
                Tok::Ident(s) if matches!(self.peek_at(1), Tok::Ident(_) | Tok::LBracket) => {
                    let name = s.clone();
                    self.pos += 1;
                    let ty = self.parse_type(depth + 1)?;
                    let mut optional = false;
                    let mut has_default = false;
                    if self.is_keyword("OPTIONAL") {
                        self.pos += 1;
                        optional = true;
                    } else if self.is_keyword("DEFAULT") {
                        self.pos += 1;
                        self.skip_value()?;
                        has_default = true;
                    }
                    fields.push(Field {
                        name,
                        ty,
                        optional,
                        has_default,
                    });
                    self.expect_separator()?;
                }
                Tok::Eof => return Err(self.err("unterminated `{`")),
                _ => return Err(self.err("expected a field name")),
            }
        }
    }

    /// After a field only `,`, `}` or the end of an extension group may follow.
    fn expect_separator(&mut self) -> Result<(), SchemaError> {
        match self.peek() {
            Tok::Comma | Tok::RBrace | Tok::RBracket => Ok(()),
            _ => Err(self.err("expected `,` or `}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag::TagClass;

    #[test]
    fn ec_private_key_module() {
        let m = parse_module(include_str!(
            "../../../../assets/asn1-modules/RFC5915_ECPrivateKey.txt"
        ))
        .unwrap();
        assert_eq!(m.tagging, TaggingDefault::Explicit);
        let (name, ty) = &m.types[0];
        assert_eq!(name, "ECPrivateKey");
        let Type::Sequence(f) = ty else { panic!() };
        assert_eq!(
            f.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["version", "privateKey", "parameters", "publicKey"]
        );
        assert!(f[0].has_default && f[2].optional && f[3].optional);
        assert!(matches!(
            &f[2].ty,
            Type::Tagged {
                class: TagClass::Context,
                number: 0,
                mode: None,
                ..
            }
        ));
    }

    #[test]
    fn all_bundled_modules_parse() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/asn1-modules");
        let mut names = std::collections::HashSet::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.file_name().unwrap() == "Known_ASN1_Types.txt" {
                continue;
            }
            let m = parse_module(&std::fs::read_to_string(&p).unwrap())
                .unwrap_or_else(|e| panic!("{p:?}: {e:?}"));
            names.extend(m.types.into_iter().map(|(n, _)| n));
        }
        for want in [
            "Certificate",
            "TBSCertificate",
            "CertificateList",
            "CertificationRequest",
            "ContentInfo",
            "SignedData",
            "PFX",
            "PrivateKeyInfo",
            "EncryptedPrivateKeyInfo",
            "RSAPrivateKey",
            "RSAPublicKey",
            "ECPrivateKey",
        ] {
            assert!(names.contains(want), "missing {want}");
        }
    }

    const SAMPLE: &str = r#"
Sample { iso(1) org(3) } DEFINITIONS IMPLICIT TAGS ::=
BEGIN
-- a comment ends at EOL
EXPORTS ALL;
IMPORTS Foo, bar FROM Other { iso(1) 2 }
        Baz FROM More;
-- closed comment -- Revived ::= INTEGER -- Hidden ::= NULL

maxSize INTEGER ::= 64
oid-x OBJECT IDENTIFIER ::= { iso(1) 2 3 }
flag BOOLEAN ::= TRUE
MY-CLASS ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type }
instance MY-CLASS ::= { { &id oid-x, &Type NULL }, ... }

Seq ::= SEQUENCE {
  a INTEGER { one(1), two(2) } (1..2),
  b OCTET STRING (SIZE(1..MAX)) OPTIONAL,
  c [0] IMPLICIT UTF8String DEFAULT "x",
  d [1] EXPLICIT BIT STRING { s(0) },
  e SEQUENCE SIZE (1..MAX) OF Other-Type,
  f SET OF INTEGER,
  g DEFAULT-LIKE DEFAULT { a 1, b { 2 } },
  h ANY DEFINED BY a OPTIONAL,
  i CLASSY.&Type({Set}{@a}),
  j Param{maxSize},
  COMPONENTS OF Base,
  ...,
  [[ 2: k INTEGER, l NULL ]],
  ... -- trailing
}
Chc ::= CHOICE { x [APPLICATION 3] IMPLICIT Seq, y [PRIVATE 4] NULL, z Mod.Seq }
Enum ::= ENUMERATED { a(0), b(1), ... }
Plain ::= GeneralizedTime
END
Ignored ::= INTEGER
"#;

    fn sample() -> Module {
        parse_module(SAMPLE).unwrap()
    }

    fn named<'a>(m: &'a Module, n: &str) -> &'a Type {
        &m.types
            .iter()
            .find(|(name, _)| name == n)
            .unwrap_or_else(|| panic!("no {n}"))
            .1
    }

    #[test]
    fn header_and_skipped_assignments() {
        let m = sample();
        assert_eq!(m.name, "Sample");
        assert_eq!(m.tagging, TaggingDefault::Implicit);
        let names: Vec<_> = m.types.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["Revived", "Seq", "Chc", "Enum", "Plain"]);
    }

    #[test]
    fn sequence_fields() {
        let m = sample();
        let Type::Sequence(f) = named(&m, "Seq") else {
            panic!()
        };
        let names: Vec<_> = f.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"]
        );
        assert_eq!(f[0].ty, Type::Builtin(universal(2)));
        assert!(f[1].optional && !f[1].has_default);
        assert!(f[2].has_default && !f[2].optional);
        assert!(matches!(
            &f[2].ty,
            Type::Tagged { class: TagClass::Context, number: 0, mode: Some(TagMode::Implicit), inner }
                if **inner == Type::Builtin(universal(12))
        ));
        assert!(matches!(
            &f[3].ty,
            Type::Tagged {
                number: 1,
                mode: Some(TagMode::Explicit),
                ..
            }
        ));
        assert_eq!(
            f[4].ty,
            Type::SequenceOf(Box::new(Type::Reference("Other-Type".into())))
        );
        assert_eq!(f[5].ty, Type::SetOf(Box::new(Type::Builtin(universal(2)))));
        assert_eq!(f[6].ty, Type::Reference("DEFAULT-LIKE".into()));
        assert!(f[6].has_default);
        assert_eq!(f[7].ty, Type::Any);
        assert!(f[7].optional);
        assert_eq!(f[8].ty, Type::Any);
        assert_eq!(f[9].ty, Type::Any);
    }

    #[test]
    fn choice_and_others() {
        let m = sample();
        let Type::Choice(f) = named(&m, "Chc") else {
            panic!()
        };
        assert!(matches!(
            &f[0].ty,
            Type::Tagged {
                class: TagClass::Application,
                number: 3,
                mode: Some(TagMode::Implicit),
                ..
            }
        ));
        assert!(matches!(
            &f[1].ty,
            Type::Tagged {
                class: TagClass::Private,
                number: 4,
                mode: None,
                ..
            }
        ));
        assert_eq!(f[2].ty, Type::Reference("Seq".into()));
        assert_eq!(*named(&m, "Enum"), Type::Builtin(universal(10)));
        assert_eq!(*named(&m, "Plain"), Type::Builtin(universal(24)));
    }

    #[test]
    fn tbs_certificate_fields() {
        let text = include_str!("../../../../assets/asn1-modules/RFC5280_PKIX1Explicit88.txt");
        let m = parse_module(text).unwrap();
        let Type::Sequence(f) = named(&m, "TBSCertificate") else {
            panic!()
        };
        assert_eq!(
            f.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            [
                "version",
                "serialNumber",
                "signature",
                "issuer",
                "validity",
                "subject",
                "subjectPublicKeyInfo",
                "issuerUniqueID",
                "subjectUniqueID",
                "extensions"
            ]
        );
        assert!(f[0].has_default);
        assert!(f[7].optional && f[9].optional);
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let nested = |n: usize| {
            format!(
                "M DEFINITIONS ::= BEGIN T ::= {}INTEGER{} END",
                "SEQUENCE { a ".repeat(n),
                " }".repeat(n)
            )
        };
        assert!(parse_module(&nested(10)).is_ok());
        let e = parse_module(&nested(200)).unwrap_err();
        assert!(e.message.contains("deeply"), "{e}");
        for bad in [
            "",
            "   ",
            "M",
            "M DEFINITIONS",
            "M DEFINITIONS ::= BEGIN",
            "M DEFINITIONS ::= BEGIN T ::= SEQUENCE { a INTEGER",
            "M DEFINITIONS ::= BEGIN T ::= SEQUENCE { a INTEGER } } END",
            "M DEFINITIONS ::= BEGIN T ::= SEQUENCE { a (INTEGER } ) END",
            "M DEFINITIONS ::= BEGIN T ::= SEQUENCE { a INTEGER DEFAULT { 1 END",
            "M DEFINITIONS ::= BEGIN T ::= [ END",
            "M DEFINITIONS ::= BEGIN T ::= [99999999999] INTEGER END",
            "M DEFINITIONS ::= BEGIN T ::= END",
            "M DEFINITIONS ::= BEGIN ::= INTEGER END",
            "M DEFINITIONS ::= BEGIN T ::= \"unterminated END",
            "M DEFINITIONS ::= BEGIN IMPORTS A FROM B END",
            "M DEFINITIONS ::= BEGIN T ::= INTEGER -- unterminated comment END",
        ] {
            assert!(parse_module(bad).is_err(), "should fail: {bad:?}");
        }
    }

    #[test]
    fn error_reports_line_and_displays() {
        let e = parse_module("M DEFINITIONS ::= BEGIN\n\nT ::= SEQUENCE { a 5 }\nEND").unwrap_err();
        assert_eq!(e.line, 3);
        assert!(e.to_string().starts_with("Line 3: "));
    }

    fn universal(number: u32) -> crate::tag::Tag {
        super::universal(number)
    }

    #[test]
    fn truncated_bundled_modules_never_panic() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/asn1-modules");
        for e in std::fs::read_dir(dir).unwrap() {
            let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
            let chars: Vec<char> = text.chars().collect();
            for cut in (0..chars.len()).step_by(53) {
                let _ = parse_module(&chars[..cut].iter().collect::<String>());
            }
        }
    }
}
