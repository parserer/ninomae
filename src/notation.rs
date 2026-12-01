//! ASN.1 value notation (X.680): printing a [`Value`] and parsing one back,
//! both directed by the schema type.
//!
//! Two deliberate departures from X.680: a value of an open type (`ANY`) is
//! written as the hex string of its encoding (`'0500'H`) as well as the
//! standard `Type : value` form, and line breaks inside a quoted string are
//! kept rather than discarded.

use crate::error::{err, Error, ErrorKind, Result};
use crate::lexer::{tokenize, Tok, Token};
use crate::schema::{Field, Kind, Schema, Type};
use crate::source::ValueAssignment;
use crate::value::Value;
use num_bigint::BigInt;
use num_traits::ToPrimitive;

const MAX_DEPTH: usize = 128;

/// Render `value` of type `ty` in ASN.1 value notation.
pub fn to_notation(schema: &Schema, ty: &Type, value: &Value) -> Result<String> {
    print(schema, ty, value, 0, 0)
}

/// `depth` bounds the recursion; `indent` is the indentation level of the
/// line the value starts on.
fn print(schema: &Schema, ty: &Type, value: &Value, depth: usize, indent: usize) -> Result<String> {
    if depth > MAX_DEPTH {
        return err(ErrorKind::DepthLimit, "value nests too deeply to print");
    }
    let resolved = schema.resolve(ty)?;
    let mismatch = || {
        Error::new(
            ErrorKind::TypeMismatch,
            format!(
                "expected {}, but the value is {}",
                crate::codec::kind_name(&resolved.base.kind),
                value.kind_name()
            ),
        )
    };
    Ok(match (&resolved.base.kind, value) {
        (_, Value::Null) => "NULL".to_string(),
        (_, Value::Boolean(b)) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        (Kind::Integer { named }, Value::Integer(n)) => match named.iter().find(|(_, v)| v == n) {
            Some((name, _)) => name.clone(),
            None => n.to_string(),
        },
        (_, Value::Integer(n)) => n.to_string(),
        (_, Value::Enumerated(name)) => name.clone(),
        (_, Value::Real(f)) => print_real(*f),
        (Kind::BitString { named }, Value::BitString { bytes, bit_len }) => {
            print_bit_string(named, bytes, *bit_len)
        }
        (_, Value::BitString { bytes, bit_len }) => print_bit_string(&[], bytes, *bit_len),
        (_, Value::OctetString(bytes)) | (_, Value::Any(bytes)) => format!("'{}'H", hex(bytes)),
        (_, Value::Oid(arcs)) => {
            let arcs: Vec<String> = arcs.iter().map(u128::to_string).collect();
            format!("{{ {} }}", arcs.join(" "))
        }
        (_, Value::String(text)) => format!("\"{}\"", text.replace('"', "\"\"")),
        (Kind::Sequence { fields, .. } | Kind::Set { fields, .. }, Value::Sequence(given)) => {
            let mut parts = Vec::new();
            for (name, component) in given {
                let field = fields.iter().find(|f| &f.name == name).ok_or_else(|| {
                    Error::new(
                        ErrorKind::TypeMismatch,
                        format!("no component named {name}"),
                    )
                })?;
                let text = print(schema, &field.ty, component, depth + 1, indent + 1)
                    .map_err(|e| e.within(name))?;
                parts.push(format!("{name} {text}"));
            }
            braces(parts, indent)
        }
        (Kind::SequenceOf(element) | Kind::SetOf(element), Value::SequenceOf(items)) => {
            let mut parts = Vec::new();
            for item in items {
                parts.push(print(schema, element, item, depth + 1, indent + 1)?);
            }
            braces(parts, indent)
        }
        (Kind::Choice { alternatives, .. }, Value::Choice(name, inner)) => {
            let alternative = alternatives
                .iter()
                .find(|a| &a.name == name)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::TypeMismatch,
                        format!("CHOICE has no alternative {name}"),
                    )
                })?;
            let text = print(schema, &alternative.ty, inner, depth + 1, indent)
                .map_err(|e| e.within(name))?;
            format!("{name} : {text}")
        }
        _ => return Err(mismatch()),
    })
}

fn print_real(f: f64) -> String {
    if f.is_nan() {
        "NOT-A-NUMBER".to_string()
    } else if f == f64::INFINITY {
        "PLUS-INFINITY".to_string()
    } else if f == f64::NEG_INFINITY {
        "MINUS-INFINITY".to_string()
    } else {
        // Rust's shortest round-trip form (`1.5`, `1e-7`) is valid realnumber syntax.
        format!("{f:?}")
    }
}

fn print_bit_string(named: &[(String, usize)], bytes: &[u8], bit_len: usize) -> String {
    let bit = |i: usize| bytes.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0);
    let set: Vec<usize> = (0..bit_len).filter(|i| bit(*i)).collect();
    let names: Option<Vec<&str>> = set
        .iter()
        .map(|i| named.iter().find(|(_, p)| p == i).map(|(n, _)| n.as_str()))
        .collect();
    // Named form drops trailing zero bits, so it is only exact when the
    // string ends in a one bit (or is empty).
    let exact = set.last().map_or(bit_len == 0, |last| last + 1 == bit_len);
    match names {
        Some(names) if !named.is_empty() && exact => {
            if names.is_empty() {
                "{}".to_string()
            } else {
                format!("{{ {} }}", names.join(", "))
            }
        }
        _ if bit_len.is_multiple_of(8) => format!("'{}'H", hex(bytes)),
        _ => format!(
            "'{}'B",
            (0..bit_len)
                .map(|i| if bit(i) { '1' } else { '0' })
                .collect::<String>()
        ),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Join the already printed members of a braced value that sits at
/// indentation level `indent`. Members are never re-indented afterwards, because a
/// quoted string may contain line breaks that must stay as they are.
fn braces(parts: Vec<String>, indent: usize) -> String {
    if parts.is_empty() {
        return "{}".to_string();
    }
    let one_line = parts.iter().all(|p| !p.contains('\n'))
        && parts.iter().map(|p| p.len() + 2).sum::<usize>() <= 76;
    if one_line {
        format!("{{ {} }}", parts.join(", "))
    } else {
        let inner = "  ".repeat(indent + 1);
        let separator = format!(",\n{inner}");
        format!(
            "{{\n{inner}{}\n{}}}",
            parts.join(&separator),
            "  ".repeat(indent)
        )
    }
}

/// Parse `text` as a value of type `ty`.
///
/// `module` names the module whose value assignments may be referenced.
pub fn parse_value(schema: &Schema, ty: &Type, module: &str, text: &str) -> Result<Value> {
    let tokens = tokenize(text, 1, 1)?;
    let mut stack = Vec::new();
    let mut parser = Parser {
        schema,
        tokens,
        pos: 0,
        module: module.to_string(),
        stack: &mut stack,
        depth: 0,
    };
    let value = parser.value(ty)?;
    parser.expect_end()?;
    Ok(value)
}

/// Parse the value of a value assignment as type `ty`. `stack` holds the
/// assignments being evaluated, to detect circular references.
pub(crate) fn parse_assignment(
    schema: &Schema,
    ty: &Type,
    assignment: &ValueAssignment,
    stack: &mut Vec<(String, String)>,
) -> Result<Value> {
    let key = (assignment.module.clone(), assignment.name.clone());
    if stack.contains(&key) {
        return err(
            ErrorKind::Notation,
            format!("value {} is defined in terms of itself", assignment.name),
        );
    }
    stack.push(key);
    let result = (|| {
        let tokens = tokenize(&assignment.value_text, assignment.line, assignment.column)?;
        let mut parser = Parser {
            schema,
            tokens,
            pos: 0,
            module: assignment.module.clone(),
            stack,
            depth: 0,
        };
        let value = parser.value(ty)?;
        parser.expect_end()?;
        Ok(value)
    })();
    stack.pop();
    result.map_err(|e: Error| match &assignment.file {
        Some(file) => e.in_file(file.clone()),
        None => e,
    })
}

struct Parser<'a> {
    schema: &'a Schema,
    tokens: Vec<Token>,
    pos: usize,
    module: String,
    stack: &'a mut Vec<(String, String)>,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_is_punct(&self, p: &str) -> bool {
        self.peek().is_some_and(|t| t.is_punct(p))
    }

    fn error_here(&self, message: impl Into<String>) -> Error {
        let e = Error::new(ErrorKind::Notation, message);
        match self.peek().or(self.tokens.last()) {
            Some(t) => e.at_position(t.line, t.column),
            None => e,
        }
    }

    fn found(&self) -> String {
        match self.peek() {
            None => "the end of the value".to_string(),
            Some(t) => match &t.tok {
                Tok::Word(w) => format!("`{w}`"),
                Tok::Number(n) => format!("`{n}`"),
                Tok::CString(_) => "a quoted string".to_string(),
                Tok::BString(_) => "a bit string".to_string(),
                Tok::HString(_) => "a hex string".to_string(),
                Tok::Punct(p) => format!("`{p}`"),
            },
        }
    }

    fn expected<T>(&self, what: &str) -> Result<T> {
        Err(self.error_here(format!("expected {what}, found {}", self.found())))
    }

    fn expect_punct(&mut self, p: &str) -> Result<()> {
        if self.peek_is_punct(p) {
            self.pos += 1;
            Ok(())
        } else {
            self.expected(&format!("`{p}`"))
        }
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        let found = self.peek_is_punct(p);
        if found {
            self.pos += 1;
        }
        found
    }

    fn expect_end(&self) -> Result<()> {
        if self.pos < self.tokens.len() {
            return self.expected("the end of the value");
        }
        Ok(())
    }

    fn lower_word(&self) -> Option<String> {
        self.peek().and_then(Token::lower_word).map(str::to_string)
    }

    /// Evaluate a reference to another value assignment as type `ty`.
    fn reference(&mut self, ty: &Type, what: &str) -> Result<Value> {
        let Some(name) = self.lower_word() else {
            return self.expected(what);
        };
        let Some(assignment) = self.schema.find_value(&self.module, &name) else {
            return Err(self.error_here(format!(
                "expected {what}, found `{name}`, which is not a defined value"
            )));
        };
        let position = self.peek().map(|t| (t.line, t.column));
        self.pos += 1;
        parse_assignment(self.schema, ty, assignment, self.stack).map_err(|e| {
            if e.file.is_some() || e.position.is_some() {
                e
            } else {
                match position {
                    Some((line, column)) => e.at_position(line, column),
                    None => e,
                }
            }
        })
    }

    fn value(&mut self, ty: &Type) -> Result<Value> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.error_here("value nests too deeply"));
        }
        let result = self.value_inner(ty);
        self.depth -= 1;
        result
    }

    fn value_inner(&mut self, ty: &Type) -> Result<Value> {
        let schema = self.schema;
        let resolved = schema.resolve(ty).map_err(|e| self.error_here(e.message))?;
        match &resolved.base.kind {
            Kind::Null => {
                if self.peek().is_some_and(|t| t.is_word("NULL")) {
                    self.pos += 1;
                    Ok(Value::Null)
                } else {
                    self.reference(ty, "NULL")
                }
            }
            Kind::Boolean => match self.peek().and_then(Token::word) {
                Some("TRUE") => {
                    self.pos += 1;
                    Ok(Value::Boolean(true))
                }
                Some("FALSE") => {
                    self.pos += 1;
                    Ok(Value::Boolean(false))
                }
                _ => self.reference(ty, "TRUE or FALSE"),
            },
            Kind::Integer { named } => {
                if let Some(n) = self.signed_integer()? {
                    return Ok(Value::Integer(n));
                }
                if let Some(word) = self.lower_word() {
                    if let Some((_, n)) = named.iter().find(|(name, _)| *name == word) {
                        self.pos += 1;
                        return Ok(Value::Integer(n.clone()));
                    }
                }
                self.reference(ty, "an integer")
            }
            Kind::Enumerated { items, .. } => {
                if let Some(word) = self.lower_word() {
                    if items.iter().any(|(name, _)| *name == word) {
                        self.pos += 1;
                        return Ok(Value::Enumerated(word));
                    }
                }
                let what = format!(
                    "one of {}",
                    items
                        .iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                self.reference(ty, &what)
            }
            Kind::Real => self.real(ty),
            Kind::BitString { named } => match self.peek().map(|t| t.tok.clone()) {
                Some(Tok::BString(bits)) => {
                    self.pos += 1;
                    Ok(bits_value(&bits))
                }
                Some(Tok::HString(digits)) => {
                    self.pos += 1;
                    Ok(Value::bit_string(unhex(&digits), digits.len() * 4))
                }
                Some(Tok::Punct("{")) => {
                    self.pos += 1;
                    let mut names = Vec::new();
                    while !self.eat_punct("}") {
                        if !names.is_empty() {
                            self.expect_punct(",")?;
                        }
                        match self.lower_word() {
                            Some(word) if named.iter().any(|(n, _)| *n == word) => {
                                self.pos += 1;
                                names.push(word);
                            }
                            _ => return self.expected("the name of a bit"),
                        }
                    }
                    crate::schema::named_bits(names.iter().map(String::as_str), named)
                        .ok_or_else(|| self.error_here("unknown bit name"))
                }
                _ => self.reference(ty, "a bit string"),
            },
            Kind::OctetString => match self.peek().map(|t| t.tok.clone()) {
                Some(Tok::HString(digits)) => {
                    self.pos += 1;
                    Ok(Value::OctetString(unhex(&digits)))
                }
                Some(Tok::BString(bits)) => {
                    self.pos += 1;
                    match bits_value(&bits) {
                        Value::BitString { bytes, .. } => Ok(Value::OctetString(bytes)),
                        other => Ok(other),
                    }
                }
                _ => self.reference(ty, "a hex string"),
            },
            Kind::Oid => {
                if self.peek_is_punct("{") {
                    self.oid()
                } else {
                    self.reference(ty, "an object identifier")
                }
            }
            Kind::String(_) | Kind::UtcTime | Kind::GeneralizedTime => {
                match self.peek().map(|t| t.tok.clone()) {
                    Some(Tok::CString(text)) => {
                        self.pos += 1;
                        Ok(Value::String(text))
                    }
                    _ => self.reference(ty, "a quoted string"),
                }
            }
            Kind::Sequence { fields, .. } | Kind::Set { fields, .. } => {
                if !self.peek_is_punct("{") {
                    return self.reference(ty, "`{`");
                }
                self.pos += 1;
                self.components(fields)
            }
            Kind::SequenceOf(element) | Kind::SetOf(element) => {
                if !self.peek_is_punct("{") {
                    return self.reference(ty, "`{`");
                }
                self.pos += 1;
                let mut items = Vec::new();
                while !self.eat_punct("}") {
                    if !items.is_empty() {
                        self.expect_punct(",")?;
                    }
                    items.push(self.value(element)?);
                }
                Ok(Value::SequenceOf(items))
            }
            Kind::Choice { alternatives, .. } => {
                let selects = self
                    .tokens
                    .get(self.pos + 1)
                    .is_some_and(|t| t.is_punct(":"));
                match self.lower_word() {
                    Some(word) if selects => {
                        let Some(alternative) = alternatives.iter().find(|a| a.name == word) else {
                            return self.expected(&format!(
                                "one of the alternatives {}",
                                alternatives
                                    .iter()
                                    .map(|a| a.name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                        };
                        self.pos += 2;
                        let inner = self.value(&alternative.ty).map_err(|e| e.within(&word))?;
                        Ok(Value::Choice(word, Box::new(inner)))
                    }
                    _ => self.reference(ty, "`alternative : value`"),
                }
            }
            Kind::Any => self.open_type(ty),
            Kind::Ref { .. } | Kind::Unsupported(_) => Err(self.error_here("type cannot be used")),
        }
    }

    fn signed_integer(&mut self) -> Result<Option<BigInt>> {
        let negative = self.peek_is_punct("-");
        let index = self.pos + usize::from(negative);
        let Some(Tok::Number(digits)) = self.tokens.get(index).map(|t| &t.tok) else {
            return Ok(None);
        };
        let Ok(n) = digits.parse::<BigInt>() else {
            return Err(self.error_here(format!("`{digits}` is not an integer")));
        };
        self.pos = index + 1;
        Ok(Some(if negative { -n } else { n }))
    }

    fn real(&mut self, ty: &Type) -> Result<Value> {
        match self.peek().and_then(Token::word) {
            Some("PLUS-INFINITY") => {
                self.pos += 1;
                return Ok(Value::Real(f64::INFINITY));
            }
            Some("MINUS-INFINITY") => {
                self.pos += 1;
                return Ok(Value::Real(f64::NEG_INFINITY));
            }
            Some("NOT-A-NUMBER") => {
                self.pos += 1;
                return Ok(Value::Real(f64::NAN));
            }
            _ => {}
        }
        if self.eat_punct("{") {
            // { mantissa M, base B, exponent E }
            let mut parts: [Option<BigInt>; 3] = [None, None, None];
            for (i, name) in ["mantissa", "base", "exponent"].iter().enumerate() {
                if i > 0 {
                    self.expect_punct(",")?;
                }
                if !self.peek().is_some_and(|t| t.is_word(name)) {
                    return self.expected(&format!("`{name}`"));
                }
                self.pos += 1;
                match self.signed_integer()? {
                    Some(n) => parts[i] = Some(n),
                    None => return self.expected("an integer"),
                }
            }
            self.expect_punct("}")?;
            let [Some(mantissa), Some(base), Some(exponent)] = parts else {
                return self.expected("mantissa, base and exponent");
            };
            let value = match base.to_u8() {
                Some(10) => format!("{mantissa}e{exponent}").parse::<f64>().ok(),
                Some(2) => match (mantissa.to_f64(), exponent.to_i32()) {
                    (Some(m), Some(e)) => Some(crate::prim::scale_by_power_of_two(m, e)),
                    _ => None,
                },
                _ => return Err(self.error_here("the base of a REAL value must be 2 or 10")),
            };
            return match value {
                Some(v) if v.is_finite() => Ok(Value::Real(v)),
                _ => Err(self.error_here("REAL value is out of range")),
            };
        }
        let negative = self.peek_is_punct("-");
        let index = self.pos + usize::from(negative);
        if let Some(Tok::Number(digits)) = self.tokens.get(index).map(|t| &t.tok) {
            return match digits.parse::<f64>() {
                Ok(v) if v.is_finite() => {
                    self.pos = index + 1;
                    Ok(Value::Real(if negative { -v } else { v }))
                }
                _ => Err(self.error_here(format!("`{digits}` is not a representable real number"))),
            };
        }
        self.reference(ty, "a real number")
    }

    fn oid(&mut self) -> Result<Value> {
        self.expect_punct("{")?;
        let mut arcs: Vec<u128> = Vec::new();
        while !self.eat_punct("}") {
            match self.peek().map(|t| t.tok.clone()) {
                Some(Tok::Number(digits)) => {
                    let Ok(n) = digits.parse::<u128>() else {
                        return Err(self.error_here(format!("`{digits}` is not a valid arc")));
                    };
                    self.pos += 1;
                    arcs.push(n);
                }
                Some(Tok::Word(word)) => {
                    // name(number), a well-known arc name, or a reference to
                    // another OBJECT IDENTIFIER or INTEGER value.
                    if self
                        .tokens
                        .get(self.pos + 1)
                        .is_some_and(|t| t.is_punct("("))
                    {
                        self.pos += 2;
                        let Some(Tok::Number(digits)) = self.peek().map(|t| t.tok.clone()) else {
                            return self.expected("an arc number");
                        };
                        let Ok(n) = digits.parse::<u128>() else {
                            return Err(self.error_here(format!("`{digits}` is not a valid arc")));
                        };
                        self.pos += 1;
                        self.expect_punct(")")?;
                        arcs.push(n);
                    } else if let Some(n) = well_known_arc(&arcs, &word) {
                        self.pos += 1;
                        arcs.push(n);
                    } else {
                        let oid_type = Type::new(Kind::Oid);
                        let integer_type = Type::new(Kind::Integer { named: Vec::new() });
                        let saved = self.pos;
                        match self.reference(&oid_type, "an arc") {
                            Ok(Value::Oid(prefix)) => arcs.extend(prefix),
                            first => {
                                self.pos = saved;
                                match self.reference(&integer_type, "an arc") {
                                    Ok(Value::Integer(n)) => match n.to_u128() {
                                        Some(n) => arcs.push(n),
                                        None => return Err(self.error_here("arc is out of range")),
                                    },
                                    _ => return first,
                                }
                            }
                        }
                    }
                }
                _ => return self.expected("an arc or `}`"),
            }
        }
        Ok(Value::Oid(arcs))
    }

    fn components(&mut self, fields: &[Field]) -> Result<Value> {
        let mut given: Vec<(usize, Value)> = Vec::new();
        while !self.eat_punct("}") {
            if !given.is_empty() {
                self.expect_punct(",")?;
            }
            let Some(name) = self.lower_word() else {
                return self.expected("a component name or `}`");
            };
            let Some(index) = fields.iter().position(|f| f.name == name) else {
                return Err(self.error_here(format!(
                    "no component named `{name}`; the type has {}",
                    fields
                        .iter()
                        .map(|f| f.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            };
            if given.iter().any(|(i, _)| *i == index) {
                return Err(self.error_here(format!("component `{name}` is given more than once")));
            }
            self.pos += 1;
            let value = self.value(&fields[index].ty).map_err(|e| e.within(&name))?;
            given.push((index, value));
        }
        if let Some(missing) = fields
            .iter()
            .enumerate()
            .find(|(i, f)| !(f.optional || f.has_default) && !given.iter().any(|(g, _)| g == i))
        {
            let previous = &self.tokens[self.pos - 1];
            return Err(Error::new(
                ErrorKind::Notation,
                format!("mandatory component `{}` is missing", missing.1.name),
            )
            .at_position(previous.line, previous.column));
        }
        given.sort_by_key(|(index, _)| *index);
        Ok(Value::Sequence(
            given
                .into_iter()
                .map(|(index, value)| (fields[index].name.clone(), value))
                .collect(),
        ))
    }

    fn open_type(&mut self, ty: &Type) -> Result<Value> {
        match self.peek().map(|t| t.tok.clone()) {
            Some(Tok::HString(digits)) => {
                self.pos += 1;
                Ok(Value::Any(unhex(&digits)))
            }
            Some(Tok::Word(word)) if word.starts_with(|c: char| c.is_ascii_uppercase()) => {
                // Type : value
                let start = self.pos;
                let mut end = self.pos;
                while end < self.tokens.len() && !self.tokens[end].is_punct(":") {
                    end += 1;
                }
                let words: Vec<&str> = self.tokens[start..end]
                    .iter()
                    .filter_map(Token::word)
                    .collect();
                let actual = match words[..] {
                    ["NULL"] => Type::new(Kind::Null),
                    ["BOOLEAN"] => Type::new(Kind::Boolean),
                    ["INTEGER"] => Type::new(Kind::Integer { named: Vec::new() }),
                    ["OCTET", "STRING"] => Type::new(Kind::OctetString),
                    ["OBJECT", "IDENTIFIER"] => Type::new(Kind::Oid),
                    ["UTF8String"] => Type::new(Kind::String(crate::prim::StringKind::Utf8)),
                    ["PrintableString"] => {
                        Type::new(Kind::String(crate::prim::StringKind::Printable))
                    }
                    ["IA5String"] => Type::new(Kind::String(crate::prim::StringKind::Ia5)),
                    [name] => self
                        .schema
                        .lookup(&self.module, name)
                        .map(|(_, module)| Type::reference(module, name))
                        .map_err(|e| self.error_here(e.message))?,
                    [module, name] if end == start + 3 => self
                        .schema
                        .find_type(&format!("{module}.{name}"))
                        .map_err(|e| self.error_here(e.message))?,
                    _ => return self.expected("a type name followed by `:`"),
                };
                self.pos = end;
                self.expect_punct(":")?;
                let position = self.peek().map(|t| (t.line, t.column));
                let inner = self.value(&actual)?;
                let encoded = self.schema.encode(&actual, &inner).map_err(|e| {
                    let e = Error::new(ErrorKind::Notation, e.to_string());
                    match position {
                        Some((line, column)) => e.at_position(line, column),
                        None => e,
                    }
                })?;
                Ok(Value::Any(encoded))
            }
            _ => self.reference(ty, "a hex string or `Type : value`"),
        }
    }
}

fn bits_value(bits: &str) -> Value {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.bytes().enumerate() {
        if b == b'1' {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    Value::BitString {
        bytes,
        bit_len: bits.len(),
    }
}

/// Hex digits to octets; an odd digit count is padded with a trailing zero
/// digit, as X.680 specifies.
fn unhex(digits: &str) -> Vec<u8> {
    let nibbles: Vec<u8> = digits
        .bytes()
        .filter_map(|b| char::from(b).to_digit(16).map(|d| d as u8))
        .collect();
    nibbles
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair.get(1).copied().unwrap_or(0))
        .collect()
}

/// Arc names that may be used without a number (X.660 annex A).
fn well_known_arc(before: &[u128], name: &str) -> Option<u128> {
    match (before, name) {
        ([], "itu-t" | "ccitt") => Some(0),
        ([], "iso") => Some(1),
        ([], "joint-iso-itu-t" | "joint-iso-ccitt") => Some(2),
        ([0], "recommendation") => Some(0),
        ([0], "question") => Some(1),
        ([0], "administration") => Some(2),
        ([0], "network-operator") => Some(3),
        ([0], "identified-organization") => Some(4),
        ([1], "standard") => Some(0),
        ([1], "registration-authority") => Some(1),
        ([1], "member-body") => Some(2),
        ([1], "identified-organization") => Some(3),
        _ => None,
    }
}
