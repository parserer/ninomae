//! Tokenizer for ASN.1 notation (X.680 clause 12), shared by the module
//! pre-pass and the value notation parser.

use crate::error::{Error, ErrorKind, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// Any reference, identifier or keyword: letters, digits and single hyphens.
    Word(String),
    /// Unsigned number, possibly with a fraction and exponent.
    Number(String),
    /// `"..."` with `""` already unescaped.
    CString(String),
    /// `'0101'B`, whitespace removed.
    BString(String),
    /// `'0AF3'H`, whitespace removed.
    HString(String),
    Punct(&'static str),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub tok: Tok,
    /// Byte range in the source text.
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl Token {
    pub fn is_punct(&self, p: &str) -> bool {
        matches!(&self.tok, Tok::Punct(q) if *q == p)
    }
    pub fn is_word(&self, w: &str) -> bool {
        matches!(&self.tok, Tok::Word(q) if q == w)
    }
    pub fn word(&self) -> Option<&str> {
        match &self.tok {
            Tok::Word(w) => Some(w),
            _ => None,
        }
    }
    /// A word starting with a lowercase letter (identifier or value reference).
    pub fn lower_word(&self) -> Option<&str> {
        self.word()
            .filter(|w| w.starts_with(|c: char| c.is_ascii_lowercase()))
    }
    /// A word starting with an uppercase letter (type reference or keyword).
    pub fn upper_word(&self) -> Option<&str> {
        self.word()
            .filter(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
    }
}

const PUNCTUATION: [&str; 19] = [
    "::=", "...", "..", "{", "}", "(", ")", "[", "]", ",", ";", ":", ".", "|", "^", "<", ">", "-",
    "@",
];
const OTHER_PUNCTUATION: [&str; 4] = ["!", "=", "&", "*"];

/// Tokenize `source`. `first_line` and `first_column` (1-based) locate the
/// start of `source` within a larger text, so reported positions are absolute.
pub fn tokenize(source: &str, first_line: usize, first_column: usize) -> Result<Vec<Token>> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = first_line;
    let mut line_start: isize = 1 - first_column as isize;
    let fail = |message: &str, line: usize, column: usize| {
        Error::new(ErrorKind::Notation, message).at_position(line, column)
    };
    while i < bytes.len() {
        let c = bytes[i];
        let column = (i as isize - line_start + 1) as usize;
        if c == b'\n' {
            line += 1;
            line_start = i as isize + 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if bytes[i..].starts_with(b"--") {
            // A comment ends at the next "--" or at the end of the line.
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                if bytes[i..].starts_with(b"--") {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            let mut depth = 1;
            i += 2;
            while depth > 0 {
                if i >= bytes.len() {
                    return Err(fail("unterminated /* comment", line, column));
                }
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        line_start = i as isize + 1;
                    }
                    i += 1;
                }
            }
        } else if c.is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let b = bytes[i];
                let hyphen_inside =
                    b == b'-' && bytes.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric());
                if b.is_ascii_alphanumeric() || hyphen_inside {
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push(Token {
                tok: Tok::Word(source[start..i].to_string()),
                start,
                end: i,
                line,
                column,
            });
        } else if c.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            // A fraction, unless the dot starts a ".." range.
            if bytes.get(i) == Some(&b'.')
                && bytes.get(i + 1) != Some(&b'.')
                && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
            {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if matches!(bytes.get(i), Some(b'e' | b'E')) {
                let mut j = i + 1;
                if matches!(bytes.get(j), Some(b'+' | b'-')) {
                    j += 1;
                }
                if bytes.get(j).is_some_and(u8::is_ascii_digit) {
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    i = j;
                }
            }
            tokens.push(Token {
                tok: Tok::Number(source[start..i].to_string()),
                start,
                end: i,
                line,
                column,
            });
        } else if c == b'"' {
            let start = i;
            let start_line = line;
            i += 1;
            let mut text = String::new();
            loop {
                let Some(&b) = bytes.get(i) else {
                    return Err(fail("unterminated string", start_line, column));
                };
                if b == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        text.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    if b == b'\n' {
                        line += 1;
                        line_start = i as isize + 1;
                    }
                    let ch = source[i..].chars().next().unwrap_or('\u{FFFD}');
                    text.push(ch);
                    i += ch.len_utf8();
                }
            }
            tokens.push(Token {
                tok: Tok::CString(text),
                start,
                end: i,
                line: start_line,
                column,
            });
        } else if c == b'\'' {
            let start = i;
            let start_line = line;
            i += 1;
            let mut digits = String::new();
            loop {
                let Some(&b) = bytes.get(i) else {
                    return Err(fail("unterminated bit or hex string", start_line, column));
                };
                i += 1;
                if b == b'\'' {
                    break;
                }
                if b == b'\n' {
                    line += 1;
                    line_start = i as isize;
                }
                if !b.is_ascii_whitespace() {
                    digits.push(char::from(b));
                }
            }
            let tok = match bytes.get(i) {
                Some(b'B') if digits.bytes().all(|b| b == b'0' || b == b'1') => {
                    Tok::BString(digits)
                }
                Some(b'H') if digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    Tok::HString(digits.to_ascii_uppercase())
                }
                Some(b'B' | b'H') => {
                    return Err(fail(
                        "invalid digit in bit or hex string",
                        start_line,
                        column,
                    ))
                }
                _ => {
                    return Err(fail(
                        "expected B or H after the closing quote",
                        start_line,
                        column,
                    ))
                }
            };
            i += 1;
            tokens.push(Token {
                tok,
                start,
                end: i,
                line: start_line,
                column,
            });
        } else {
            let rest = &source[i..];
            let Some(p) = PUNCTUATION
                .iter()
                .chain(OTHER_PUNCTUATION.iter())
                .find(|p| rest.starts_with(**p))
            else {
                let ch = rest.chars().next().unwrap_or('?');
                return Err(fail(&format!("unexpected character {ch:?}"), line, column));
            };
            tokens.push(Token {
                tok: Tok::Punct(p),
                start: i,
                end: i + p.len(),
                line,
                column,
            });
            i += p.len();
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(source: &str) -> Vec<String> {
        tokenize(source, 1, 1)
            .unwrap()
            .into_iter()
            .map(|t| match t.tok {
                Tok::Word(w) => w,
                Tok::Number(n) => n,
                Tok::CString(s) => format!("\"{s}\""),
                Tok::BString(s) => format!("'{s}'B"),
                Tok::HString(s) => format!("'{s}'H"),
                Tok::Punct(p) => p.to_string(),
            })
            .collect()
    }

    #[test]
    fn tokens() {
        assert_eq!(
            words("id-x Foo ::= { a 1, b -2.5e3 } -- note -- c /* x /* y */ z */ (1..10)"),
            [
                "id-x", "Foo", "::=", "{", "a", "1", ",", "b", "-", "2.5e3", "}", "c", "(", "1",
                "..", "10", ")"
            ]
        );
        assert_eq!(
            words(r#""say ""hi""" 'ab 0F'H '01 1'B"#),
            ["\"say \"hi\"\"", "'AB0F'H", "'011'B"]
        );
        assert_eq!(words("a--comment\nb"), ["a", "b"]);
    }

    #[test]
    fn positions() {
        let tokens = tokenize("a\n  bb 'FF'H", 1, 1).unwrap();
        assert_eq!((tokens[1].line, tokens[1].column), (2, 3));
        assert_eq!((tokens[2].line, tokens[2].column), (2, 6));
        let tokens = tokenize("x\ny", 10, 5).unwrap();
        assert_eq!((tokens[0].line, tokens[0].column), (10, 5));
        assert_eq!((tokens[1].line, tokens[1].column), (11, 1));
        let e = tokenize("a\n  $", 1, 1).unwrap_err();
        assert_eq!(e.position, Some((2, 3)));
    }
}
