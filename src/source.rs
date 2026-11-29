//! Pre-pass over ASN.1 module source.
//!
//! The schema parser this crate builds on (`rasn-compiler`) handles type
//! definitions well but silently drops or misreads many value assignments.
//! This pass therefore finds every value assignment, hands its text to the
//! crate's own value notation parser, and replaces it in the text given to
//! the schema parser with a hidden type assignment that names its type.
//! Line numbers are preserved so schema diagnostics stay accurate.

use crate::error::{Error, ErrorKind, Result};
use crate::lexer::{tokenize, Tok, Token};
use std::collections::BTreeSet;

/// Prefix of the hidden type assignments standing in for extracted values.
pub(crate) const HIDDEN_PREFIX: &str = "NinomaeValueType";

/// A value assignment `name Type ::= value` found in a module.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueAssignment {
    pub module: String,
    pub name: String,
    /// Source text of the governing type.
    pub type_text: String,
    /// Source text of the value.
    pub value_text: String,
    /// Position of `value_text` in its file (1-based).
    pub line: usize,
    pub column: usize,
    /// Name of the hidden type assignment that stands for `type_text`, if one
    /// had to be generated.
    pub hidden_type: Option<String>,
    pub file: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Prepared {
    /// Source text to hand to the schema parser.
    pub text: String,
    pub values: Vec<ValueAssignment>,
}

const BUILTIN_WORDS: [&str; 30] = [
    "INTEGER",
    "BOOLEAN",
    "NULL",
    "REAL",
    "OCTET",
    "BIT",
    "STRING",
    "OBJECT",
    "IDENTIFIER",
    "SEQUENCE",
    "SET",
    "OF",
    "CHOICE",
    "ENUMERATED",
    "ANY",
    "UTCTime",
    "GeneralizedTime",
    "UTF8String",
    "PrintableString",
    "IA5String",
    "NumericString",
    "VisibleString",
    "BMPString",
    "UniversalString",
    "TeletexString",
    "T61String",
    "GeneralString",
    "GraphicString",
    "VideotexString",
    "ISO646String",
];

struct Assignment {
    /// Index of the first token of the assignment.
    start: usize,
    /// Index of the `::=` token.
    assign: usize,
    /// For value assignments: the index of the name token.
    value_name: Option<usize>,
}

/// Index of the token that opens the group closed at `close`.
fn group_start(tokens: &[Token], close: usize, floor: usize) -> Option<usize> {
    let (open, shut) = match &tokens[close].tok {
        Tok::Punct(")") => ("(", ")"),
        Tok::Punct("}") => ("{", "}"),
        Tok::Punct("]") => ("[", "]"),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut i = close;
    loop {
        if tokens[i].is_punct(shut) {
            depth += 1;
        } else if tokens[i].is_punct(open) {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        if i == floor {
            return None;
        }
        i -= 1;
    }
}

fn rhs_is_value(tokens: &[Token], assign: usize, floor: usize) -> bool {
    let Some(next) = tokens.get(assign + 1) else {
        return false;
    };
    match &next.tok {
        Tok::Number(_) | Tok::CString(_) | Tok::BString(_) | Tok::HString(_) => true,
        Tok::Punct(p) => matches!(*p, "{" | "-"),
        Tok::Word(w) => match w.as_str() {
            "TRUE" | "FALSE" | "PLUS-INFINITY" | "MINUS-INFINITY" | "NOT-A-NUMBER" => true,
            "NULL" => {
                // `x NULL ::= NULL` and `x Alias ::= NULL` are values;
                // `Alias ::= NULL` is a type.
                let before = &tokens[assign - 1];
                before.is_word("NULL")
                    || (assign >= floor + 3
                        && before.upper_word().is_some()
                        && tokens[assign - 2].lower_word().is_some()
                        && !tokens[assign - 3].is_punct("::=")
                        && !tokens[assign - 3].is_punct(":")
                        && !tokens[assign - 3].is_punct("."))
            }
            _ => {
                // A lowercase word is a value, unless it starts a selection
                // type (`alt < Choice`).
                next.lower_word().is_some()
                    && !tokens.get(assign + 2).is_some_and(|t| t.is_punct("<"))
            }
        },
    }
}

/// Classify the assignment whose `::=` is at `assign`; `floor` is the first
/// token that may belong to it.
fn classify(tokens: &[Token], assign: usize, floor: usize) -> Assignment {
    let fallback = Assignment {
        start: assign.saturating_sub(1).max(floor),
        assign,
        value_name: None,
    };
    if assign <= floor {
        return fallback;
    }
    if !rhs_is_value(tokens, assign, floor) {
        // Type (or class, or macro) assignment: `Name ::=`, `Name {params} ::=`
        // or `Name MACRO ::=`.
        let mut name = assign - 1;
        if tokens[name].is_punct("}") {
            match group_start(tokens, name, floor) {
                Some(open) if open > floor => name = open - 1,
                _ => return fallback,
            }
        } else if tokens[name].is_word("MACRO") && name > floor {
            name -= 1;
        }
        return Assignment {
            start: name,
            assign,
            value_name: None,
        };
    }
    // Value-like right-hand side: walk back over the governing type to the name.
    let mut i = assign - 1;
    loop {
        let token = &tokens[i];
        if token.lower_word().is_some() {
            if i + 1 < assign {
                return Assignment {
                    start: i,
                    assign,
                    value_name: Some(i),
                };
            }
            return fallback;
        }
        let type_token = token.upper_word().is_some() || token.is_punct(".");
        if !type_token {
            match group_start(tokens, i, floor) {
                Some(open) => i = open,
                None => break,
            }
        }
        if i <= floor {
            break;
        }
        i -= 1;
    }
    // No lowercase name: an object set such as `Set CLASS ::= { ... }`.
    Assignment {
        start: assign.saturating_sub(2).max(floor),
        assign,
        value_name: None,
    }
}

struct ModuleSpan {
    name: String,
    /// Tokens strictly between `BEGIN` and the matching `END`.
    body: std::ops::Range<usize>,
}

fn find_modules(tokens: &[Token]) -> Vec<ModuleSpan> {
    let mut modules = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if !tokens[i].is_word("DEFINITIONS") || i == 0 {
            i += 1;
            continue;
        }
        let mut name_index = i - 1;
        if tokens[name_index].is_punct("}") {
            match group_start(tokens, name_index, 0) {
                Some(open) if open > 0 => name_index = open - 1,
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        let Some(name) = tokens[name_index].upper_word() else {
            i += 1;
            continue;
        };
        let Some(begin) = (i..tokens.len()).find(|j| tokens[*j].is_word("BEGIN")) else {
            break;
        };
        let mut depth = 1;
        let mut end = begin + 1;
        while end < tokens.len() {
            if tokens[end].is_word("BEGIN") {
                depth += 1;
            } else if tokens[end].is_word("END") {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            end += 1;
        }
        modules.push(ModuleSpan {
            name: name.to_string(),
            body: begin + 1..end,
        });
        i = end + 1;
    }
    modules
}

fn assignments(tokens: &[Token], body: std::ops::Range<usize>) -> Vec<Assignment> {
    let mut found = Vec::new();
    let mut braces = 0usize;
    let mut nested_begin = 0usize;
    let mut floor = body.start;
    let mut i = body.start;
    while i < body.end {
        let token = &tokens[i];
        if braces == 0
            && nested_begin == 0
            && (token.is_word("IMPORTS") || token.is_word("EXPORTS"))
        {
            while i < body.end && !tokens[i].is_punct(";") {
                i += 1;
            }
            floor = i + 1;
        } else if token.is_punct("{") || token.is_punct("(") || token.is_punct("[") {
            braces += 1;
        } else if token.is_punct("}") || token.is_punct(")") || token.is_punct("]") {
            braces = braces.saturating_sub(1);
        } else if token.is_word("BEGIN") {
            nested_begin += 1;
        } else if token.is_word("END") {
            nested_begin = nested_begin.saturating_sub(1);
        } else if token.is_punct("::=") && braces == 0 && nested_begin == 0 {
            let assignment = classify(tokens, i, floor);
            floor = i + 1;
            found.push(assignment);
        }
        i += 1;
    }
    found
}

fn is_class_like(word: &str) -> bool {
    word.len() > 1
        && !word.bytes().any(|b| b.is_ascii_lowercase())
        && !BUILTIN_WORDS.contains(&word)
}

/// The types defined by `source` as `(module, name)`, used to tell values of
/// all-caps types from information objects of a class, and to notice
/// definitions the schema parser drops.
///
/// Fails on a parameterized type that refers to itself: the schema parser
/// recurses without bound on those.
pub(crate) fn defined_types(source: &str) -> Result<Vec<(String, String)>> {
    let tokens = tokenize(source, 1, 1).map_err(as_schema_error)?;
    let mut names = Vec::new();
    for module in find_modules(&tokens) {
        let found = assignments(&tokens, module.body.clone());
        for (n, a) in found.iter().enumerate() {
            let is_class = tokens.get(a.assign + 1).is_some_and(|t| t.is_word("CLASS"));
            let Some(name) = tokens[a.start].upper_word() else {
                continue;
            };
            if a.value_name.is_some() || is_class {
                continue;
            }
            let parameterized = tokens[a.assign - 1].is_punct("}");
            // `Set CLASS ::= { ... }` (an object set) has two words before `::=`.
            if !parameterized && a.start + 1 != a.assign {
                continue;
            }
            if parameterized {
                let end = found.get(n + 1).map_or(module.body.end, |next| next.start);
                if tokens[a.assign + 1..end].iter().any(|t| t.is_word(name)) {
                    return Err(Error::new(
                        ErrorKind::Unsupported,
                        format!("recursive parameterized type {name} is not supported"),
                    )
                    .at_position(tokens[a.start].line, tokens[a.start].column));
                }
                continue;
            }
            names.push((module.name.clone(), name.to_string()));
        }
    }
    Ok(names)
}

/// Split `source` into one text per module, each padded so that line and
/// column numbers match the original. Empty if no module header is found.
pub(crate) fn split_modules(source: &str) -> Result<Vec<String>> {
    let tokens = tokenize(source, 1, 1).map_err(as_schema_error)?;
    let mut texts = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        if !token.is_word("DEFINITIONS") || i == 0 {
            continue;
        }
        let mut name_index = i - 1;
        if tokens[name_index].is_punct("}") {
            match group_start(&tokens, name_index, 0) {
                Some(open) if open > 0 => name_index = open - 1,
                _ => continue,
            }
        }
        if tokens[name_index].upper_word().is_none() {
            continue;
        }
        let Some(module) = find_modules(&tokens[name_index..]).into_iter().next() else {
            continue;
        };
        let start = &tokens[name_index];
        // `body.end` is the END token, relative to `name_index`.
        let end = tokens
            .get(name_index + module.body.end)
            .map_or(source.len(), |t| t.end);
        let mut text = "\n".repeat(start.line - 1);
        text.push_str(&" ".repeat(start.column - 1));
        // Without a tag default a module has EXPLICIT TAGS (X.680 13.2); the
        // schema parser assumes IMPLICIT, so state the default for it.
        let header_end = (i..tokens.len())
            .find(|j| tokens[*j].is_punct("::="))
            .unwrap_or(i);
        if tokens[i..header_end].iter().any(|t| t.is_word("TAGS")) {
            text.push_str(&source[start.start..end]);
        } else {
            text.push_str(&source[start.start..token.end]);
            text.push_str(" EXPLICIT TAGS");
            text.push_str(&source[token.end..end]);
        }
        text.push('\n');
        texts.push((end, text));
    }
    // A module header found inside an earlier module's span is not a module.
    let mut result = Vec::new();
    let mut covered = 0;
    for (end, text) in texts {
        if end > covered {
            covered = end;
            result.push(text);
        }
    }
    Ok(result)
}

fn as_schema_error(mut e: Error) -> Error {
    e.kind = ErrorKind::Schema;
    e
}

/// Split `source` into text for the schema parser and its value assignments.
///
/// `known_types` are the type names defined anywhere in the schema (see
/// [`defined_types`]); `counter` numbers the hidden types across files.
pub(crate) fn prepare(
    source: &str,
    file: Option<&str>,
    known_types: &BTreeSet<String>,
    counter: &mut usize,
) -> Result<Prepared> {
    let tokens = tokenize(source, 1, 1).map_err(as_schema_error)?;
    if let Some(t) = tokens.iter().find(|t| t.is_word("RELATIVE-OID")) {
        return Err(
            Error::new(ErrorKind::Unsupported, "RELATIVE-OID is not supported")
                .at_position(t.line, t.column),
        );
    }
    let mut values = Vec::new();
    // (byte range to replace, replacement text)
    let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for module in find_modules(&tokens) {
        let found = assignments(&tokens, module.body.clone());
        for (n, a) in found.iter().enumerate() {
            let Some(name_index) = a.value_name else {
                continue;
            };
            let end = found.get(n + 1).map_or(module.body.end, |next| next.start);
            if a.assign + 1 >= end {
                continue;
            }
            let type_tokens = &tokens[name_index + 1..a.assign];
            // `name CLASS ::= { ... }` defines an information object, not a value.
            if let [only] = type_tokens {
                if only
                    .word()
                    .is_some_and(|w| is_class_like(w) && !known_types.contains(w))
                {
                    continue;
                }
            }
            let type_text = &source[type_tokens[0].start..type_tokens[type_tokens.len() - 1].end];
            let first = &tokens[a.assign + 1];
            let last = &tokens[end - 1];
            let words: Vec<&str> = type_tokens.iter().filter_map(Token::word).collect();
            // Simple constants stay visible to the schema parser, which needs
            // them to resolve constraints and defaults that refer to them.
            let keep = words.len() == type_tokens.len()
                && matches!(
                    words[..],
                    ["INTEGER"] | ["BOOLEAN"] | ["OBJECT", "IDENTIFIER"]
                );
            let hidden_type = if keep {
                None
            } else {
                let hidden = format!("{HIDDEN_PREFIX}{}", *counter);
                *counter += 1;
                let span = tokens[name_index].start..last.end;
                let newlines = source[span.clone()].matches('\n').count();
                edits.push((
                    span,
                    format!(
                        "{hidden} ::= {}{}",
                        type_text.replace('\n', " "),
                        "\n".repeat(newlines)
                    ),
                ));
                Some(hidden)
            };
            values.push(ValueAssignment {
                module: module.name.clone(),
                name: tokens[name_index].word().unwrap_or_default().to_string(),
                type_text: type_text.to_string(),
                value_text: source[first.start..last.end].to_string(),
                line: first.line,
                column: first.column,
                hidden_type,
                file: file.map(str::to_string),
            });
        }
    }
    let mut text = String::with_capacity(source.len());
    let mut cursor = 0;
    for (range, replacement) in edits {
        text.push_str(&source[cursor..range.start]);
        text.push_str(&replacement);
        cursor = range.end;
    }
    text.push_str(&source[cursor..]);
    Ok(Prepared { text, values })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE: &str = "Test { iso 1 } DEFINITIONS IMPLICIT TAGS ::= BEGIN
IMPORTS Other FROM Elsewhere;
ub INTEGER ::= 10
id-x OBJECT IDENTIFIER ::= { iso 2 }
A ::= SEQUENCE { n INTEGER (0..ub), b BOOLEAN DEFAULT TRUE }
Alias ::= NULL
PDU ::= CHOICE { a A, n NULL }
a1 A ::= { n 1,
  b FALSE }
list SEQUENCE OF A ::= { a1, { n 2 } }
nothing Alias ::= NULL
flag BOOLEAN ::= TRUE
B ::= INTEGER
pdu PDU ::= a : a1
obj SOME-CLASS ::= { &id 1 }
big INTEGER ::= 123456789012345678901234567890123456789012345678901234567890
END
";

    #[test]
    fn extracts_values_and_keeps_types() {
        let known: BTreeSet<String> = defined_types(MODULE)
            .unwrap()
            .into_iter()
            .map(|(_, n)| n)
            .collect();
        assert_eq!(
            known.iter().map(String::as_str).collect::<Vec<_>>(),
            ["A", "Alias", "B", "PDU"]
        );
        let mut counter = 0;
        let prepared = prepare(MODULE, Some("t.asn1"), &known, &mut counter).unwrap();
        let summary: Vec<(&str, &str, &str, bool)> = prepared
            .values
            .iter()
            .map(|v| {
                (
                    v.name.as_str(),
                    v.type_text.as_str(),
                    v.value_text.as_str(),
                    v.hidden_type.is_some(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("ub", "INTEGER", "10", false),
                ("id-x", "OBJECT IDENTIFIER", "{ iso 2 }", false),
                ("a1", "A", "{ n 1,\n  b FALSE }", true),
                ("list", "SEQUENCE OF A", "{ a1, { n 2 } }", true),
                ("nothing", "Alias", "NULL", true),
                ("flag", "BOOLEAN", "TRUE", false),
                ("pdu", "PDU", "a : a1", true),
                (
                    "big",
                    "INTEGER",
                    "123456789012345678901234567890123456789012345678901234567890",
                    false
                ),
            ]
        );
        assert_eq!(
            (prepared.values[2].line, prepared.values[2].column),
            (8, 10)
        );
        assert_eq!(prepared.text.lines().count(), MODULE.lines().count());
        assert!(prepared
            .text
            .contains("NinomaeValueType0 ::= A\n\nNinomaeValueType1 ::= SEQUENCE OF A\n"));
        assert!(prepared.text.contains("obj SOME-CLASS ::= { &id 1 }"));
        assert!(prepared.text.contains("B ::= INTEGER"));
        assert_eq!(prepared.values[0].module, "Test");
    }

    #[test]
    fn recursive_parameterized_type_is_rejected() {
        let e = defined_types(
            "M DEFINITIONS ::= BEGIN\nList { T } ::= SEQUENCE { e T, next List { T } OPTIONAL }\nEND",
        )
        .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Unsupported);
        assert_eq!(e.position, Some((2, 1)));
        // a parameterized type that is not recursive is left to the schema parser
        assert!(
            defined_types("M DEFINITIONS ::= BEGIN\nS { T } ::= SEQUENCE { e T }\nEND")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn splits_modules_keeping_positions() {
        let source = "-- header\nA DEFINITIONS ::= BEGIN\nX ::= INTEGER\nEND\n\n  B { iso 1 } DEFINITIONS ::= BEGIN\nY ::= NULL\nEND -- done\n";
        let parts = split_modules(source).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(
            parts[0],
            "\nA DEFINITIONS EXPLICIT TAGS ::= BEGIN\nX ::= INTEGER\nEND\n"
        );
        assert_eq!(
            parts[1],
            "\n\n\n\n\n  B { iso 1 } DEFINITIONS EXPLICIT TAGS ::= BEGIN\nY ::= NULL\nEND\n"
        );
        let stated = split_modules("C DEFINITIONS IMPLICIT TAGS ::= BEGIN END").unwrap();
        assert_eq!(stated[0], "C DEFINITIONS IMPLICIT TAGS ::= BEGIN END\n");
        assert!(split_modules("nothing here").unwrap().is_empty());
    }

    #[test]
    fn relative_oid_is_rejected() {
        let e = prepare(
            "M DEFINITIONS ::= BEGIN\nR ::= RELATIVE-OID\nEND",
            None,
            &BTreeSet::new(),
            &mut 0,
        )
        .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Unsupported);
        assert_eq!(e.position, Some((2, 7)));
    }
}
