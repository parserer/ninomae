//! Schema-driven encoding to DER and decoding from BER or DER.

use crate::error::{err, Error, ErrorKind, Result};
use crate::prim;
use crate::schema::{Constraints, Field, Kind, Resolved, Schema, Type};
use crate::tlv::{write_tlv, Reader, Rules, Tag, Tlv};
use crate::value::Value;
use num_bigint::BigInt;
use std::borrow::Cow;

impl Schema {
    /// Encode `value` as type `ty` in DER.
    ///
    /// DER is also valid BER, so the result can be used wherever either is
    /// expected.
    pub fn encode(&self, ty: &Type, value: &Value) -> Result<Vec<u8>> {
        self.encode_type(ty, value, 0)
    }

    /// Decode exactly one value of type `ty` from `bytes`.
    ///
    /// With [`Rules::Der`] every deviation from the canonical encoding is an
    /// error of kind [`ErrorKind::NotDer`]; with [`Rules::Ber`] all BER forms
    /// are accepted.
    pub fn decode(&self, ty: &Type, bytes: &[u8], rules: Rules) -> Result<Value> {
        let mut reader = Reader::new(bytes, rules);
        let value = self.decode_type(ty, &mut reader)?;
        reader.finish()?;
        Ok(value)
    }

    fn encode_type(&self, ty: &Type, value: &Value, depth: usize) -> Result<Vec<u8>> {
        if depth > crate::tlv::MAX_DEPTH {
            return err(ErrorKind::DepthLimit, "value nests too deeply to encode");
        }
        let resolved = self.resolve(ty)?;
        check_constraints(&resolved, value)?;
        let mut bytes = match &resolved.base.kind {
            Kind::Choice { alternatives, .. } => {
                let Value::Choice(name, inner) = value else {
                    return mismatch("CHOICE", value);
                };
                let Some(alternative) = alternatives.iter().find(|a| &a.name == name) else {
                    return err(
                        ErrorKind::TypeMismatch,
                        format!(
                            "CHOICE has no alternative {name}; it has {}",
                            list(alternatives.iter().map(|a| a.name.as_str()))
                        ),
                    );
                };
                self.encode_type(&alternative.ty, inner, depth + 1)
                    .map_err(|e| e.within(name))?
            }
            Kind::Any => {
                let Value::Any(raw) = value else {
                    return mismatch("an open type", value);
                };
                // The output is DER, so the embedded encoding must be too, as
                // far as that can be told without knowing its type.
                check_open_type(raw, Rules::Der).map_err(|e| {
                    Error::new(
                        e.kind,
                        format!(
                            "open type value is not one complete DER encoding: {}",
                            e.message
                        ),
                    )
                })?;
                raw.clone()
            }
            kind => {
                let (constructed, content) = self.encode_content(kind, value, depth)?;
                let mut out = Vec::with_capacity(content.len() + 6);
                let tag = resolved.layers[resolved.layers.len() - 1];
                write_tlv(&mut out, tag, constructed, &content);
                out
            }
        };
        for wrapper in wrappers(&resolved).iter().rev() {
            let mut out = Vec::with_capacity(bytes.len() + 6);
            write_tlv(&mut out, *wrapper, true, &bytes);
            bytes = out;
        }
        Ok(bytes)
    }

    /// Contents octets of a value of a tagged base type, and whether the
    /// encoding is constructed.
    fn encode_content(&self, kind: &Kind, value: &Value, depth: usize) -> Result<(bool, Vec<u8>)> {
        let content = match (kind, value) {
            (Kind::Null, Value::Null) => Vec::new(),
            (Kind::Boolean, Value::Boolean(b)) => prim::encode_boolean(*b),
            (Kind::Integer { .. }, Value::Integer(n)) => prim::encode_integer(n),
            (Kind::Enumerated { items, .. }, Value::Enumerated(name)) => {
                let Some((_, number)) = items.iter().find(|(item, _)| item == name) else {
                    return err(
                        ErrorKind::TypeMismatch,
                        format!("ENUMERATED has no item {name}"),
                    );
                };
                prim::encode_integer(number)
            }
            (Kind::Real, Value::Real(f)) => prim::encode_real(*f),
            (Kind::BitString { named }, Value::BitString { bytes, bit_len }) => {
                if named.is_empty() {
                    prim::encode_bit_string(bytes, *bit_len)?
                } else {
                    // With a named bit list, trailing zero bits are not
                    // significant and DER removes them (X.690 11.2.2).
                    prim::encode_bit_string(bytes, *bit_len)?;
                    let (bytes, bit_len) = strip_trailing_zero_bits(bytes, *bit_len);
                    prim::encode_bit_string(&bytes, bit_len)?
                }
            }
            (Kind::OctetString, Value::OctetString(bytes)) => bytes.clone(),
            (Kind::Oid, Value::Oid(arcs)) => prim::encode_oid(arcs)?,
            (Kind::String(kind), Value::String(text)) => prim::encode_string(*kind, text)?,
            (Kind::UtcTime, Value::String(text)) => {
                prim::check_utc_time(text, Rules::Der)?;
                text.as_bytes().to_vec()
            }
            (Kind::GeneralizedTime, Value::String(text)) => {
                prim::check_generalized_time(text, Rules::Der)?;
                text.as_bytes().to_vec()
            }
            (Kind::Sequence { fields, .. }, Value::Sequence(given)) => {
                let parts = self.encode_fields(fields, given, depth)?;
                return Ok((true, parts.concat()));
            }
            (Kind::Set { fields, .. }, Value::Sequence(given)) => {
                // DER orders SET components by tag (X.690 10.3).
                let mut parts = self.encode_fields(fields, given, depth)?;
                parts.sort_by_key(|part| leading_tag(part));
                return Ok((true, parts.concat()));
            }
            (Kind::SequenceOf(element), Value::SequenceOf(items)) => {
                let parts = self.encode_elements(element, items, depth)?;
                return Ok((true, parts.concat()));
            }
            (Kind::SetOf(element), Value::SequenceOf(items)) => {
                // DER orders SET OF elements by their encodings (X.690 11.6).
                let mut parts = self.encode_elements(element, items, depth)?;
                parts.sort();
                return Ok((true, parts.concat()));
            }
            (kind, value) => return mismatch(kind_name(kind), value),
        };
        Ok((false, content))
    }

    fn encode_fields(
        &self,
        fields: &[Field],
        given: &[(String, Value)],
        depth: usize,
    ) -> Result<Vec<Vec<u8>>> {
        for (i, (name, _)) in given.iter().enumerate() {
            if !fields.iter().any(|f| &f.name == name) {
                return err(
                    ErrorKind::TypeMismatch,
                    format!(
                        "no component named {name}; the type has {}",
                        list(fields.iter().map(|f| f.name.as_str()))
                    ),
                );
            }
            if given[..i].iter().any(|(earlier, _)| earlier == name) {
                return err(
                    ErrorKind::TypeMismatch,
                    format!("component {name} is given more than once"),
                );
            }
        }
        let mut parts = Vec::new();
        for field in fields {
            match given.iter().find(|(name, _)| name == &field.name) {
                // A value equal to the DEFAULT is not encoded (X.690 11.5).
                Some((_, value)) if field.default.as_ref() == Some(value) => {}
                Some((_, value)) => parts.push(
                    self.encode_type(&field.ty, value, depth + 1)
                        .map_err(|e| e.within(&field.name))?,
                ),
                None if field.optional || field.has_default => {}
                None => {
                    return err(
                        ErrorKind::TypeMismatch,
                        format!("mandatory component {} is missing", field.name),
                    )
                }
            }
        }
        Ok(parts)
    }

    fn encode_elements(
        &self,
        element: &Type,
        items: &[Value],
        depth: usize,
    ) -> Result<Vec<Vec<u8>>> {
        items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                self.encode_type(element, item, depth + 1)
                    .map_err(|e| e.within(&format!("[{i}]")))
            })
            .collect()
    }

    pub(crate) fn decode_type(&self, ty: &Type, reader: &mut Reader<'_>) -> Result<Value> {
        let resolved = self.resolve(ty)?;
        let value = self.decode_layers(&resolved, 0, reader)?;
        check_constraints(&resolved, &value).map_err(|e| e.at(reader.offset()))?;
        Ok(value)
    }

    fn decode_layers(
        &self,
        resolved: &Resolved<'_>,
        index: usize,
        reader: &mut Reader<'_>,
    ) -> Result<Value> {
        let wrappers = wrappers(resolved);
        if index < wrappers.len() {
            let tlv = read_expecting(reader, wrappers[index])?;
            if !tlv.constructed {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    format!("explicit tag {} must be constructed", tlv.tag),
                )
                .at(tlv.offset));
            }
            let mut child = reader.child(&tlv)?;
            let value = self.decode_layers(resolved, index + 1, &mut child)?;
            child.finish()?;
            return Ok(value);
        }
        match &resolved.base.kind {
            Kind::Choice { alternatives, .. } => {
                let offset = reader.offset();
                let Some(tag) = reader.peek_tag()? else {
                    return Err(Error::new(
                        ErrorKind::Truncated,
                        "expected a CHOICE value, found the end of input",
                    )
                    .at(offset));
                };
                for alternative in alternatives {
                    let matches = self
                        .leading_tags(&alternative.ty)?
                        .is_none_or(|tags| tags.contains(&tag));
                    if matches {
                        let inner = self
                            .decode_type(&alternative.ty, reader)
                            .map_err(|e| e.within(&alternative.name))?;
                        return Ok(Value::Choice(alternative.name.clone(), Box::new(inner)));
                    }
                }
                Err(Error::new(
                    ErrorKind::UnexpectedTag,
                    format!(
                        "tag {tag} does not select any CHOICE alternative ({})",
                        list(alternatives.iter().map(|a| a.name.as_str()))
                    ),
                )
                .at(offset))
            }
            Kind::Any => {
                let tlv = reader.read()?;
                if reader.rules() == Rules::Der {
                    check_open_type(tlv.raw, Rules::Der).map_err(|e| Error {
                        offset: e.offset.map(|o| o + tlv.offset),
                        ..e
                    })?;
                }
                Ok(Value::Any(tlv.raw.to_vec()))
            }
            kind => {
                let tag = resolved.layers[resolved.layers.len() - 1];
                let tlv = read_expecting(reader, tag)?;
                self.decode_content(kind, &tlv, reader)
                    .map_err(|e| e.at(tlv.offset))
            }
        }
    }

    fn decode_content(&self, kind: &Kind, tlv: &Tlv<'_>, reader: &Reader<'_>) -> Result<Value> {
        let rules = reader.rules();
        let value = match kind {
            Kind::Null => {
                if !primitive(tlv, "NULL")?.is_empty() {
                    return err(ErrorKind::Malformed, "NULL must have no contents octets");
                }
                Value::Null
            }
            Kind::Boolean => Value::Boolean(prim::decode_boolean(primitive(tlv, "BOOLEAN")?)?),
            Kind::Integer { .. } => {
                Value::Integer(prim::decode_integer(primitive(tlv, "INTEGER")?)?)
            }
            Kind::Enumerated { items, .. } => {
                let number = prim::decode_integer(primitive(tlv, "ENUMERATED")?)?;
                match items.iter().find(|(_, n)| *n == number) {
                    Some((name, _)) => Value::Enumerated(name.clone()),
                    None => {
                        return err(
                            ErrorKind::InvalidValue,
                            format!("{number} is not a value of the ENUMERATED type"),
                        )
                    }
                }
            }
            Kind::Real => Value::Real(prim::decode_real(primitive(tlv, "REAL")?, rules)?),
            Kind::Oid => Value::Oid(prim::decode_oid(primitive(tlv, "OBJECT IDENTIFIER")?)?),
            Kind::BitString { .. } => {
                let (bytes, bit_len) = bit_string_contents(tlv, reader)?;
                Value::BitString { bytes, bit_len }
            }
            Kind::OctetString => Value::OctetString(octets(tlv, reader)?.into_owned()),
            Kind::String(kind) => Value::String(prim::decode_string(*kind, &octets(tlv, reader)?)?),
            Kind::UtcTime | Kind::GeneralizedTime => {
                let bytes = octets(tlv, reader)?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| Error::new(ErrorKind::InvalidValue, "time value is not ASCII"))?;
                if matches!(kind, Kind::UtcTime) {
                    prim::check_utc_time(text, rules)?;
                } else {
                    prim::check_generalized_time(text, rules)?;
                }
                return Ok(Value::String(text.to_string()));
            }
            Kind::Sequence { fields, extensible } => {
                return self.decode_sequence(fields, *extensible, tlv, reader)
            }
            Kind::Set { fields, extensible } => {
                return self.decode_set(fields, *extensible, tlv, reader)
            }
            Kind::SequenceOf(element) => return self.decode_elements(element, false, tlv, reader),
            Kind::SetOf(element) => return self.decode_elements(element, true, tlv, reader),
            Kind::Choice { .. } | Kind::Any | Kind::Ref { .. } | Kind::Unsupported(_) => {
                return err(
                    ErrorKind::Schema,
                    "internal error: untagged type reached decode_content",
                )
            }
        };
        if rules == Rules::Der {
            // DER has one encoding per value: anything that does not
            // re-encode to the same octets is not DER.
            let (_, canonical) = self.encode_content(kind, &value, 0)?;
            if canonical != tlv.content {
                return err(
                    ErrorKind::NotDer,
                    format!("{} is not in its canonical DER form", kind_name(kind)),
                );
            }
        }
        Ok(value)
    }

    fn decode_sequence(
        &self,
        fields: &[Field],
        extensible: bool,
        tlv: &Tlv<'_>,
        reader: &Reader<'_>,
    ) -> Result<Value> {
        let mut child = constructed(tlv, reader, "SEQUENCE")?;
        let mut present = Vec::new();
        for field in fields {
            let next = child.peek_tag()?;
            let matches = match next {
                Some(tag) => self
                    .leading_tags(&field.ty)?
                    .is_none_or(|tags| tags.contains(&tag)),
                None => false,
            };
            if matches {
                let offset = child.offset();
                let value = self
                    .decode_type(&field.ty, &mut child)
                    .map_err(|e| e.within(&field.name))?;
                check_not_default(field, &value, child.rules()).map_err(|e| e.at(offset))?;
                present.push((field.name.clone(), value));
            } else if !(field.optional || field.has_default) {
                return Err(match next {
                    Some(tag) => Error::new(
                        ErrorKind::UnexpectedTag,
                        format!("expected component {}, found tag {tag}", field.name),
                    ),
                    None => Error::new(
                        ErrorKind::Truncated,
                        format!("mandatory component {} is missing", field.name),
                    ),
                }
                .at(child.offset()));
            }
        }
        skip_extensions(&mut child, extensible)?;
        Ok(Value::Sequence(present))
    }

    fn decode_set(
        &self,
        fields: &[Field],
        extensible: bool,
        tlv: &Tlv<'_>,
        reader: &Reader<'_>,
    ) -> Result<Value> {
        let mut child = constructed(tlv, reader, "SET")?;
        let mut found: Vec<Option<Value>> = vec![None; fields.len()];
        let mut previous: Option<Tag> = None;
        while let Some(tag) = child.peek_tag()? {
            let offset = child.offset();
            if child.rules() == Rules::Der && previous.is_some_and(|p| p > tag) {
                return Err(
                    Error::new(ErrorKind::NotDer, "SET components are not in tag order").at(offset),
                );
            }
            previous = Some(tag);
            let mut index = None;
            for (i, field) in fields.iter().enumerate() {
                if found[i].is_none()
                    && self
                        .leading_tags(&field.ty)?
                        .is_none_or(|tags| tags.contains(&tag))
                {
                    index = Some(i);
                    break;
                }
            }
            let Some(i) = index else {
                if extensible {
                    child.read()?;
                    continue;
                }
                return Err(Error::new(
                    ErrorKind::UnexpectedTag,
                    format!("tag {tag} does not match any remaining SET component"),
                )
                .at(offset));
            };
            let value = self
                .decode_type(&fields[i].ty, &mut child)
                .map_err(|e| e.within(&fields[i].name))?;
            check_not_default(&fields[i], &value, child.rules()).map_err(|e| e.at(offset))?;
            found[i] = Some(value);
        }
        let mut present = Vec::new();
        for (field, value) in fields.iter().zip(found) {
            match value {
                Some(value) => present.push((field.name.clone(), value)),
                None if field.optional || field.has_default => {}
                None => {
                    return Err(Error::new(
                        ErrorKind::Truncated,
                        format!("mandatory component {} is missing", field.name),
                    )
                    .at(child.offset()))
                }
            }
        }
        Ok(Value::Sequence(present))
    }

    fn decode_elements(
        &self,
        element: &Type,
        is_set: bool,
        tlv: &Tlv<'_>,
        reader: &Reader<'_>,
    ) -> Result<Value> {
        let mut child = constructed(tlv, reader, if is_set { "SET OF" } else { "SEQUENCE OF" })?;
        let mut items = Vec::new();
        let mut previous: Option<&[u8]> = None;
        while !child.is_empty() {
            let start = child.offset();
            let item = self
                .decode_type(element, &mut child)
                .map_err(|e| e.within(&format!("[{}]", items.len())))?;
            if is_set && child.rules() == Rules::Der {
                let base = tlv.content_offset();
                let raw = &tlv.content[start - base..child.offset() - base];
                if previous.is_some_and(|p| p > raw) {
                    return Err(Error::new(
                        ErrorKind::NotDer,
                        "SET OF elements are not sorted by their encodings",
                    )
                    .at(start));
                }
                previous = Some(raw);
            }
            items.push(item);
        }
        Ok(Value::SequenceOf(items))
    }
}

/// Check that `raw` is exactly one encoding whose tags and lengths, at every
/// level of nesting, follow `rules`. The contents of primitive encodings
/// cannot be checked without knowing their types.
fn check_open_type(raw: &[u8], rules: Rules) -> Result<()> {
    fn walk(reader: &mut Reader<'_>) -> Result<()> {
        while !reader.is_empty() {
            let tlv = reader.read()?;
            if tlv.constructed {
                walk(&mut reader.child(&tlv)?)?;
            }
        }
        Ok(())
    }
    let mut reader = Reader::new(raw, rules);
    let tlv = reader.read()?;
    reader.finish()?;
    if tlv.constructed {
        walk(&mut reader.child(&tlv)?)?;
    }
    Ok(())
}

fn wrappers<'a>(resolved: &'a Resolved<'_>) -> &'a [Tag] {
    let count = resolved.layers.len() - usize::from(resolved.has_own_tag);
    &resolved.layers[..count]
}

fn read_expecting<'a>(reader: &mut Reader<'a>, expected: Tag) -> Result<Tlv<'a>> {
    let offset = reader.offset();
    match reader.peek_tag()? {
        Some(tag) if tag == expected => reader.read(),
        Some(tag) => Err(Error::new(
            ErrorKind::UnexpectedTag,
            format!("expected tag {expected}, found {tag}"),
        )
        .at(offset)),
        None => Err(Error::new(
            ErrorKind::Truncated,
            format!("expected tag {expected}, found the end of input"),
        )
        .at(offset)),
    }
}

fn primitive<'a>(tlv: &Tlv<'a>, what: &str) -> Result<&'a [u8]> {
    if tlv.constructed {
        return err(
            ErrorKind::Malformed,
            format!("{what} must use the primitive encoding"),
        );
    }
    Ok(tlv.content)
}

fn constructed<'a>(tlv: &Tlv<'a>, reader: &Reader<'a>, what: &str) -> Result<Reader<'a>> {
    if !tlv.constructed {
        return err(
            ErrorKind::Malformed,
            format!("{what} must use the constructed encoding"),
        );
    }
    reader.child(tlv)
}

/// Contents of an OCTET STRING-like value, joining the segments of a BER
/// constructed encoding (X.690 8.7.3).
fn octets<'a>(tlv: &Tlv<'a>, reader: &Reader<'a>) -> Result<Cow<'a, [u8]>> {
    if !tlv.constructed {
        return Ok(Cow::Borrowed(tlv.content));
    }
    if reader.rules() == Rules::Der {
        return err(
            ErrorKind::NotDer,
            "DER strings must use the primitive encoding",
        );
    }
    let mut joined = Vec::new();
    let mut child = reader.child(tlv)?;
    while !child.is_empty() {
        let segment = read_expecting(&mut child, Tag::OCTET_STRING)?;
        joined.extend_from_slice(&octets(&segment, &child)?);
    }
    Ok(Cow::Owned(joined))
}

fn bit_string_contents(tlv: &Tlv<'_>, reader: &Reader<'_>) -> Result<(Vec<u8>, usize)> {
    if !tlv.constructed {
        return prim::decode_bit_string(tlv.content);
    }
    if reader.rules() == Rules::Der {
        return err(
            ErrorKind::NotDer,
            "DER strings must use the primitive encoding",
        );
    }
    let mut bytes = Vec::new();
    let mut bit_len = 0;
    let mut child = reader.child(tlv)?;
    while !child.is_empty() {
        if bit_len % 8 != 0 {
            return err(
                ErrorKind::Malformed,
                "only the last segment of a constructed BIT STRING may have unused bits",
            );
        }
        let segment = read_expecting(&mut child, Tag::BIT_STRING)?;
        let (segment_bytes, segment_bits) = bit_string_contents(&segment, &child)?;
        bytes.extend_from_slice(&segment_bytes);
        bit_len += segment_bits;
    }
    Ok((bytes, bit_len))
}

fn strip_trailing_zero_bits(bytes: &[u8], bit_len: usize) -> (Vec<u8>, usize) {
    let mut len = bit_len.min(bytes.len() * 8);
    while len > 0 && bytes[(len - 1) / 8] & (0x80 >> ((len - 1) % 8)) == 0 {
        len -= 1;
    }
    (bytes[..len.div_ceil(8)].to_vec(), len)
}

fn skip_extensions(child: &mut Reader<'_>, extensible: bool) -> Result<()> {
    if extensible {
        // Unknown extension additions are skipped, not preserved.
        while !child.is_empty() {
            child.read()?;
        }
    }
    child.finish().map_err(|e| Error {
        message: format!("{} after the last component", e.message),
        ..e
    })
}

fn check_not_default(field: &Field, value: &Value, rules: Rules) -> Result<()> {
    if rules == Rules::Der && field.default.as_ref() == Some(value) {
        return err(
            ErrorKind::NotDer,
            format!(
                "component {} is encoded although it has its DEFAULT value",
                field.name
            ),
        );
    }
    Ok(())
}

fn leading_tag(encoding: &[u8]) -> Option<Tag> {
    Reader::new(encoding, Rules::Ber).peek_tag().ok().flatten()
}

fn check_constraints(resolved: &Resolved<'_>, value: &Value) -> Result<()> {
    for constraints in &resolved.constraints {
        check_one(constraints, value)?;
    }
    Ok(())
}

fn check_one(constraints: &Constraints, value: &Value) -> Result<()> {
    if let Value::Integer(n) = value {
        for ranges in &constraints.value {
            if !ranges.iter().any(|r| r.contains(n)) {
                return err(
                    ErrorKind::Constraint,
                    format!("{n} is outside the permitted range {}", describe(ranges)),
                );
            }
        }
    }
    let size = match value {
        Value::String(s) => Some(s.chars().count()),
        Value::OctetString(bytes) => Some(bytes.len()),
        Value::BitString { bit_len, .. } => Some(*bit_len),
        Value::SequenceOf(items) => Some(items.len()),
        _ => None,
    };
    if let Some(size) = size {
        let size = BigInt::from(size);
        for ranges in &constraints.size {
            if !ranges.iter().any(|r| r.contains(&size)) {
                return err(
                    ErrorKind::Constraint,
                    format!(
                        "size {size} is outside the permitted SIZE {}",
                        describe(ranges)
                    ),
                );
            }
        }
    }
    Ok(())
}

fn describe(ranges: &[crate::schema::Range]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .map(|r| {
            let bound = |b: &Option<BigInt>, open: &str| {
                b.as_ref().map_or(open.to_string(), BigInt::to_string)
            };
            if r.min.is_some() && r.min == r.max {
                bound(&r.min, "")
            } else {
                format!("{}..{}", bound(&r.min, "MIN"), bound(&r.max, "MAX"))
            }
        })
        .collect();
    format!("({})", parts.join(" | "))
}

fn list<'a>(names: impl Iterator<Item = &'a str>) -> String {
    names.collect::<Vec<_>>().join(", ")
}

fn mismatch<T>(expected: &str, value: &Value) -> Result<T> {
    err(
        ErrorKind::TypeMismatch,
        format!(
            "expected {expected}, but the value is {}",
            value.kind_name()
        ),
    )
}

pub(crate) fn kind_name(kind: &Kind) -> &'static str {
    match kind {
        Kind::Null => "NULL",
        Kind::Boolean => "BOOLEAN",
        Kind::Integer { .. } => "INTEGER",
        Kind::Enumerated { .. } => "ENUMERATED",
        Kind::Real => "REAL",
        Kind::BitString { .. } => "BIT STRING",
        Kind::OctetString => "OCTET STRING",
        Kind::Oid => "OBJECT IDENTIFIER",
        Kind::String(kind) => kind.name(),
        Kind::UtcTime => "UTCTime",
        Kind::GeneralizedTime => "GeneralizedTime",
        Kind::Sequence { .. } => "SEQUENCE",
        Kind::Set { .. } => "SET",
        Kind::SequenceOf(_) => "SEQUENCE OF",
        Kind::SetOf(_) => "SET OF",
        Kind::Choice { .. } => "CHOICE",
        Kind::Any => "an open type",
        Kind::Ref { .. } => "a referenced type",
        Kind::Unsupported(_) => "an unsupported type",
    }
}
