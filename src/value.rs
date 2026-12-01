//! Dynamically typed ASN.1 values.

use num_bigint::BigInt;

/// A value of any ASN.1 type the crate supports.
///
/// A value does not carry its type: the same `Value::String` is encoded as a
/// `UTF8String`, a `PrintableString` or a `UTCTime` depending on the schema
/// type it is paired with.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Boolean(bool),
    /// INTEGER of any size.
    Integer(BigInt),
    /// ENUMERATED, by the name of the enumeration item.
    Enumerated(String),
    Real(f64),
    /// BIT STRING: `bit_len` bits stored most significant bit first in `bytes`;
    /// unused trailing bits of the last octet are zero.
    BitString {
        bytes: Vec<u8>,
        bit_len: usize,
    },
    OctetString(Vec<u8>),
    /// OBJECT IDENTIFIER as its arcs.
    Oid(Vec<u128>),
    /// Any restricted character string type, UTCTime or GeneralizedTime.
    String(String),
    /// SEQUENCE or SET: the components that are present, by name.
    Sequence(Vec<(String, Value)>),
    /// SEQUENCE OF or SET OF.
    SequenceOf(Vec<Value>),
    /// CHOICE: the selected alternative.
    Choice(String, Box<Value>),
    /// An open type (`ANY`): one complete BER encoding, kept verbatim.
    Any(Vec<u8>),
}

impl Value {
    pub fn integer(n: impl Into<BigInt>) -> Value {
        Value::Integer(n.into())
    }

    pub fn string(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }

    /// Build a BIT STRING value, clearing any unused trailing bits.
    pub fn bit_string(mut bytes: Vec<u8>, bit_len: usize) -> Value {
        bytes.truncate(bit_len.div_ceil(8));
        bytes.resize(bit_len.div_ceil(8), 0);
        let unused = bytes.len() * 8 - bit_len;
        if let Some(last) = bytes.last_mut() {
            *last &= 0xFFu8 << unused;
        }
        Value::BitString { bytes, bit_len }
    }

    /// Look up a component of a SEQUENCE or SET value by name.
    pub fn field(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Sequence(fields) => fields.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Short description of the variant, for error messages.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Value::Null => "NULL",
            Value::Boolean(_) => "BOOLEAN",
            Value::Integer(_) => "INTEGER",
            Value::Enumerated(_) => "ENUMERATED",
            Value::Real(_) => "REAL",
            Value::BitString { .. } => "BIT STRING",
            Value::OctetString(_) => "OCTET STRING",
            Value::Oid(_) => "OBJECT IDENTIFIER",
            Value::String(_) => "character string",
            Value::Sequence(_) => "SEQUENCE or SET",
            Value::SequenceOf(_) => "SEQUENCE OF or SET OF",
            Value::Choice(..) => "CHOICE",
            Value::Any(_) => "open type",
        }
    }
}
