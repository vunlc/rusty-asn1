//! Tokeniser for ASN.1 module text.

use super::parser::SchemaError;

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// Identifier or keyword; `&name` field references keep their `&`.
    Ident(String),
    /// Numeric literal, kept as text so huge values cannot overflow the lexer.
    Number(String),
    /// Quoted string or `'...'B`/`'...'H` literal body.
    Str,
    Assign,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    DotDot,
    Ellipsis,
    Colon,
    Other(char),
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
}

pub fn lex(text: &str) -> Result<Vec<Token>, SchemaError> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let at = |i: usize| c.get(i).copied();
    while i < c.len() {
        let ch = c[i];
        let start_line = line;
        let tok = match ch {
            '\n' => {
                line += 1;
                i += 1;
                continue;
            }
            _ if ch.is_whitespace() || ch == '\u{feff}' => {
                i += 1;
                continue;
            }
            '-' if at(i + 1) == Some('-') => {
                // Comment: ends at the next `--` or at the end of the line.
                i += 2;
                while i < c.len() && c[i] != '\n' {
                    if c[i] == '-' && at(i + 1) == Some('-') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            '-' | '0'..='9' if ch != '-' || at(i + 1).is_some_and(|d| d.is_ascii_digit()) => {
                let s = i;
                i += 1;
                while at(i).is_some_and(|d| d.is_ascii_digit()) {
                    i += 1;
                }
                Tok::Number(c[s..i].iter().collect())
            }
            _ if ch.is_ascii_alphabetic()
                || (ch == '&' && at(i + 1).is_some_and(|d| d.is_ascii_alphabetic())) =>
            {
                let s = i;
                i += 1;
                while let Some(d) = at(i) {
                    let hyphen_inside =
                        d == '-' && at(i + 1).is_some_and(|n| n.is_ascii_alphanumeric());
                    if d.is_ascii_alphanumeric() || d == '_' || hyphen_inside {
                        i += 1;
                    } else {
                        break;
                    }
                }
                Tok::Ident(c[s..i].iter().collect())
            }
            ':' if at(i + 1) == Some(':') && at(i + 2) == Some('=') => {
                i += 3;
                Tok::Assign
            }
            '.' => {
                if at(i + 1) == Some('.') && at(i + 2) == Some('.') {
                    i += 3;
                    Tok::Ellipsis
                } else if at(i + 1) == Some('.') {
                    i += 2;
                    Tok::DotDot
                } else {
                    i += 1;
                    Tok::Dot
                }
            }
            '"' | '\'' => {
                i += 1;
                loop {
                    match at(i) {
                        None => {
                            return Err(SchemaError {
                                line: start_line,
                                message: "unterminated string".into(),
                            });
                        }
                        Some(q) if q == ch => {
                            // A doubled `""` is an escaped quote.
                            if ch == '"' && at(i + 1) == Some('"') {
                                i += 2;
                            } else {
                                i += 1;
                                break;
                            }
                        }
                        Some(n) => {
                            if n == '\n' {
                                line += 1;
                            }
                            i += 1;
                        }
                    }
                }
                Tok::Str
            }
            _ => {
                i += 1;
                match ch {
                    '{' => Tok::LBrace,
                    '}' => Tok::RBrace,
                    '(' => Tok::LParen,
                    ')' => Tok::RParen,
                    '[' => Tok::LBracket,
                    ']' => Tok::RBracket,
                    ',' => Tok::Comma,
                    ';' => Tok::Semi,
                    ':' => Tok::Colon,
                    other => Tok::Other(other),
                }
            }
        };
        out.push(Token {
            tok,
            line: start_line,
        });
    }
    Ok(out)
}
