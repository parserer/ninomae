//! JSON output following the JSON Encoding Rules (X.697).
//!
//! Output only: this crate does not read JER. One departure from X.697: the
//! value of an open type (`ANY`) is written as the hex string of its BER
//! encoding, because its actual type is not known to the schema.

use crate::error::{err, Error, ErrorKind, Result};
use crate::notation::hex;
use crate::schema::{Kind, Resolved, Schema, Type};
use crate::value::Value;
use serde_json::{Map, Number, Value as Json};

/// Convert `value` of type `ty` to its JER representation.
pub fn to_jer(schema: &Schema, ty: &Type, value: &Value) -> Result<Json> {
    convert(schema, ty, value, 0)
}

fn convert(schema: &Schema, ty: &Type, value: &Value, depth: usize) -> Result<Json> {
    if depth > crate::tlv::MAX_DEPTH * 2 {
        return err(ErrorKind::DepthLimit, "value nests too deeply to convert");
    }
    let resolved = schema.resolve(ty)?;
    Ok(match (&resolved.base.kind, value) {
        (_, Value::Null) => Json::Null,
        (_, Value::Boolean(b)) => Json::Bool(*b),
        (_, Value::Integer(n)) => Json::Number(
            n.to_string()
                .parse::<Number>()
                .map_err(|e| Error::new(ErrorKind::InvalidValue, e.to_string()))?,
        ),
        (_, Value::Enumerated(name)) => Json::String(name.clone()),
        (_, Value::Real(f)) => {
            if f.is_nan() {
                Json::String("NaN".into())
            } else if *f == f64::INFINITY {
                Json::String("INF".into())
            } else if *f == f64::NEG_INFINITY {
                Json::String("-INF".into())
            } else if *f == 0.0 && f.is_sign_negative() {
                Json::String("-0".into())
            } else {
                Number::from_f64(*f).map(Json::Number).unwrap_or(Json::Null)
            }
        }
        (_, Value::BitString { bytes, bit_len }) => {
            if has_fixed_size(&resolved) {
                Json::String(hex(bytes))
            } else {
                let mut object = Map::new();
                object.insert("value".into(), Json::String(hex(bytes)));
                object.insert("length".into(), Json::Number(Number::from(*bit_len)));
                Json::Object(object)
            }
        }
        (_, Value::OctetString(bytes)) | (_, Value::Any(bytes)) => Json::String(hex(bytes)),
        (_, Value::Oid(arcs)) => Json::String(
            arcs.iter()
                .map(u128::to_string)
                .collect::<Vec<_>>()
                .join("."),
        ),
        (_, Value::String(text)) => Json::String(text.clone()),
        (Kind::Sequence { fields, .. } | Kind::Set { fields, .. }, Value::Sequence(given)) => {
            let mut object = Map::new();
            for (name, component) in given {
                let field = fields.iter().find(|f| &f.name == name).ok_or_else(|| {
                    Error::new(
                        ErrorKind::TypeMismatch,
                        format!("no component named {name}"),
                    )
                })?;
                let json =
                    convert(schema, &field.ty, component, depth + 1).map_err(|e| e.within(name))?;
                object.insert(name.clone(), json);
            }
            Json::Object(object)
        }
        (Kind::SequenceOf(element) | Kind::SetOf(element), Value::SequenceOf(items)) => {
            Json::Array(
                items
                    .iter()
                    .map(|item| convert(schema, element, item, depth + 1))
                    .collect::<Result<_>>()?,
            )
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
            let mut object = Map::new();
            object.insert(
                name.clone(),
                convert(schema, &alternative.ty, inner, depth + 1).map_err(|e| e.within(name))?,
            );
            Json::Object(object)
        }
        (kind, value) => {
            return err(
                ErrorKind::TypeMismatch,
                format!(
                    "expected {}, but the value is {}",
                    crate::codec::kind_name(kind),
                    value.kind_name()
                ),
            )
        }
    })
}

/// True if a SIZE constraint fixes the length to a single value.
fn has_fixed_size(resolved: &Resolved<'_>) -> bool {
    resolved.constraints.iter().any(|c| {
        c.size
            .iter()
            .any(|ranges| matches!(&ranges[..], [r] if r.min.is_some() && r.min == r.max))
    })
}
