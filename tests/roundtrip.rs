//! Property tests: random values of every type in a broad schema survive
//! encoding, decoding, value notation and JER; and no byte string, however
//! mangled, is accepted as DER unless it is the canonical encoding of what
//! it decodes to.

use ninomae::prim::StringKind;
use ninomae::schema::{Kind, Range};
use ninomae::{Rules, Schema, Type, Value};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use proptest::prelude::*;
use std::sync::Arc;

const MODULE: &str = r#"
Prop DEFINITIONS AUTOMATIC TAGS ::= BEGIN

Colour ::= ENUMERATED { red(0), green(1), blue(5), negative(-3) }
Flags ::= BIT STRING { a(0), b(1), c(9) }
Small ::= INTEGER (-5..300)
Named ::= INTEGER { zero(0), one(1) }

Leaf ::= CHOICE {
  n NULL,
  b BOOLEAN,
  i INTEGER,
  s Small,
  named Named,
  e Colour,
  r REAL,
  bits BIT STRING,
  flags Flags,
  octets OCTET STRING (SIZE (0..5)),
  oid OBJECT IDENTIFIER,
  utf8 UTF8String,
  printable PrintableString (SIZE (1..8)),
  ia5 IA5String,
  numeric NumericString,
  visible VisibleString,
  bmp BMPString,
  universal UniversalString,
  teletex TeletexString,
  utc UTCTime,
  gen GeneralizedTime,
  open ANY
}

Record ::= SEQUENCE {
  id INTEGER,
  flag BOOLEAN DEFAULT FALSE,
  level Small DEFAULT 7,
  colour Colour DEFAULT green,
  note UTF8String OPTIONAL,
  leaf Leaf
}

Bag ::= SET {
  x INTEGER OPTIONAL,
  y BOOLEAN,
  z UTF8String DEFAULT "z",
  inner Record OPTIONAL
}

Tree ::= SEQUENCE {
  value Leaf,
  children SEQUENCE (SIZE (0..3)) OF Tree OPTIONAL
}

Mixed ::= CHOICE {
  record Record,
  bag Bag,
  tree Tree,
  list SEQUENCE OF Leaf,
  set SET OF Small,
  records SET OF Record,
  wrapped Wrapped,
  deep Deep
}

Wrapped ::= [APPLICATION 40] EXPLICIT Leaf
Deep ::= [PRIVATE 1000] EXPLICIT SEQUENCE { a [0] EXPLICIT Inner }

Inner ::= [1] EXPLICIT INTEGER

END
"#;

fn schema() -> Arc<Schema> {
    let schema = Schema::parse(MODULE).expect("test schema loads");
    assert!(schema.warnings.is_empty(), "{:?}", schema.warnings);
    assert_eq!(schema.unusable_types(), []);
    Arc::new(schema)
}

fn bounds(ranges: &[Vec<Range>]) -> Option<(i64, i64)> {
    let range = ranges.first()?.first()?;
    Some((range.min.as_ref()?.to_i64()?, range.max.as_ref()?.to_i64()?))
}

fn chars_of(kind: StringKind) -> BoxedStrategy<char> {
    match kind {
        StringKind::Numeric => {
            prop::sample::select("0123456789 ".chars().collect::<Vec<_>>()).boxed()
        }
        StringKind::Printable => {
            prop::sample::select("ABCxyz019 '()+,-./:=?".chars().collect::<Vec<_>>()).boxed()
        }
        StringKind::Visible => (0x20u8..=0x7E).prop_map(char::from).boxed(),
        StringKind::Ia5 => (0u8..=0x7F).prop_map(char::from).boxed(),
        StringKind::Teletex | StringKind::Videotex | StringKind::Graphic | StringKind::General => {
            any::<u8>().prop_map(char::from).boxed()
        }
        StringKind::Bmp => any::<char>()
            .prop_filter("in the BMP", |c| (*c as u32) <= 0xFFFF)
            .boxed(),
        StringKind::Utf8 | StringKind::Universal => any::<char>().boxed(),
    }
}

fn two_digits(max: u32) -> impl Strategy<Value = String> {
    (0..=max).prop_map(|n| format!("{n:02}"))
}

/// A random value of `ty`, in the normal form the decoder produces: DEFAULT
/// values absent, SET OF elements in encoding order, named bit strings
/// without trailing zero bits.
fn arb_value(schema: Arc<Schema>, ty: Type, depth: u32) -> BoxedStrategy<Value> {
    let resolved = schema.resolve(&ty).expect("type resolves");
    let size = resolved
        .constraints
        .iter()
        .find_map(|c| bounds(&c.size))
        .map(|(min, max)| (min as usize, max as usize));
    let value_range = resolved.constraints.iter().find_map(|c| bounds(&c.value));
    match resolved.base.kind.clone() {
        Kind::Null => Just(Value::Null).boxed(),
        Kind::Boolean => any::<bool>().prop_map(Value::Boolean).boxed(),
        Kind::Integer { .. } => match value_range {
            Some((min, max)) => (min..=max).prop_map(Value::integer).boxed(),
            None => prop_oneof![
                (-300i64..300).prop_map(Value::integer),
                any::<i64>().prop_map(Value::integer),
                prop::collection::vec(any::<u8>(), 1..40)
                    .prop_map(|bytes| Value::Integer(BigInt::from_signed_bytes_be(&bytes))),
            ]
            .boxed(),
        },
        Kind::Enumerated { items, .. } => prop::sample::select(items)
            .prop_map(|(name, _)| Value::Enumerated(name))
            .boxed(),
        Kind::Real => prop_oneof![
            any::<f64>().prop_filter("NaN is not equal to itself", |f| !f.is_nan()),
            prop::sample::select(vec![
                0.0,
                -0.0,
                1.0,
                -1.5,
                f64::INFINITY,
                f64::NEG_INFINITY,
                5e-324,
                f64::MAX
            ]),
        ]
        .prop_map(Value::Real)
        .boxed(),
        Kind::BitString { named } => (prop::collection::vec(any::<u8>(), 0..5), 0usize..8)
            .prop_map(move |(bytes, drop)| {
                let mut bit_len = (bytes.len() * 8).saturating_sub(drop);
                if !named.is_empty() {
                    while bit_len > 0
                        && bytes[(bit_len - 1) / 8] & (0x80 >> ((bit_len - 1) % 8)) == 0
                    {
                        bit_len -= 1;
                    }
                }
                Value::bit_string(bytes, bit_len)
            })
            .boxed(),
        Kind::OctetString => {
            let (min, max) = size.unwrap_or((0, 12));
            prop::collection::vec(any::<u8>(), min..=max)
                .prop_map(Value::OctetString)
                .boxed()
        }
        Kind::Oid => (
            0u128..3,
            any::<u8>(),
            prop::collection::vec(any::<u64>(), 0..6),
            any::<u128>(),
        )
            .prop_map(|(first, second, rest, big)| {
                let second = if first < 2 {
                    u128::from(second % 40)
                } else {
                    u128::from(second) * 7
                };
                let mut arcs = vec![first, second];
                arcs.extend(rest.into_iter().map(u128::from));
                if big % 3 == 0 {
                    arcs.push(big);
                }
                Value::Oid(arcs)
            })
            .boxed(),
        Kind::String(kind) => {
            let (min, max) = size.unwrap_or((0, 10));
            prop::collection::vec(chars_of(kind), min..=max)
                .prop_map(|chars| Value::String(chars.into_iter().collect()))
                .boxed()
        }
        Kind::UtcTime => (
            two_digits(99),
            1u32..=12,
            1u32..=28,
            two_digits(23),
            two_digits(59),
            two_digits(59),
        )
            .prop_map(|(y, mo, d, h, mi, s)| Value::String(format!("{y}{mo:02}{d:02}{h}{mi}{s}Z")))
            .boxed(),
        Kind::GeneralizedTime => (
            1000u32..=9999,
            1u32..=12,
            1u32..=28,
            two_digits(23),
            two_digits(59),
            two_digits(59),
            prop::option::of(1u32..=999),
        )
            .prop_map(|(y, mo, d, h, mi, s, fraction)| {
                let fraction = fraction.map_or(String::new(), |f| {
                    format!(".{}", format!("{f:03}").trim_end_matches('0'))
                });
                Value::String(format!("{y}{mo:02}{d:02}{h}{mi}{s}{fraction}Z"))
            })
            .boxed(),
        Kind::Sequence { fields, .. } | Kind::Set { fields, .. } => {
            let mut strategy: BoxedStrategy<Vec<(String, Value)>> = Just(Vec::new()).boxed();
            for field in fields {
                let can_omit = field.optional || field.has_default;
                // Recursive components are left out once the value is deep.
                let present: BoxedStrategy<Option<Value>> = if can_omit && depth == 0 {
                    Just(None).boxed()
                } else {
                    let inner =
                        arb_value(schema.clone(), field.ty.clone(), depth.saturating_sub(1));
                    if can_omit {
                        prop::option::of(inner).boxed()
                    } else {
                        inner.prop_map(Some).boxed()
                    }
                };
                strategy = (strategy, present)
                    .prop_map(move |(mut given, value)| {
                        if let Some(value) = value {
                            if field.default.as_ref() != Some(&value) {
                                given.push((field.name.clone(), value));
                            }
                        }
                        given
                    })
                    .boxed();
            }
            strategy.prop_map(Value::Sequence).boxed()
        }
        Kind::SequenceOf(element) | Kind::SetOf(element) => {
            let sorted = matches!(resolved.base.kind, Kind::SetOf(_));
            let (min, max) = size.unwrap_or((0, 4));
            let max = if depth == 0 { min } else { max };
            let element_schema = schema.clone();
            prop::collection::vec(
                arb_value(schema.clone(), (*element).clone(), depth.saturating_sub(1)),
                min..=max,
            )
            .prop_map(move |mut items| {
                if sorted {
                    items.sort_by_key(|item| {
                        element_schema
                            .encode(&element, item)
                            .expect("element encodes")
                    });
                }
                Value::SequenceOf(items)
            })
            .boxed()
        }
        Kind::Choice { alternatives, .. } => {
            // Deep down, only alternatives that cannot recurse are chosen.
            let usable: Vec<_> = alternatives
                .into_iter()
                .filter(|a| {
                    depth > 0
                        || schema.resolve(&a.ty).is_ok_and(|r| {
                            !matches!(
                                r.base.kind,
                                Kind::Sequence { .. }
                                    | Kind::Set { .. }
                                    | Kind::SequenceOf(_)
                                    | Kind::SetOf(_)
                                    | Kind::Choice { .. }
                            )
                        })
                })
                .collect();
            let schema = schema.clone();
            prop::sample::select(usable)
                .prop_flat_map(move |alternative| {
                    let name = alternative.name.clone();
                    arb_value(schema.clone(), alternative.ty, depth.saturating_sub(1))
                        .prop_map(move |inner| Value::Choice(name.clone(), Box::new(inner)))
                })
                .boxed()
        }
        Kind::Any => prop_oneof![
            Just(vec![0x05, 0x00]),
            prop::collection::vec(any::<u8>(), 0..6).prop_map(|bytes| {
                let mut tlv = vec![0x04, bytes.len() as u8];
                tlv.extend(bytes);
                tlv
            }),
            Just(vec![0x30, 0x05, 0xA1, 0x03, 0x01, 0x01, 0x07]),
        ]
        .prop_map(Value::Any)
        .boxed(),
        Kind::Ref { .. } | Kind::Unsupported(_) => unreachable!("resolve returns a base type"),
    }
}

fn top_value() -> impl Strategy<Value = (Arc<Schema>, Type, Value)> {
    let schema = schema();
    let names: Vec<String> = schema
        .type_names()
        .map(|(_, name)| name.to_string())
        .collect();
    prop::sample::select(names).prop_flat_map(move |name| {
        let ty = schema.find_type(&name).expect("type exists");
        let schema = schema.clone();
        arb_value(schema.clone(), ty.clone(), 3)
            .prop_map(move |value| (schema.clone(), ty.clone(), value))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn encode_then_decode_is_identity((schema, ty, value) in top_value()) {
        let der = schema.encode(&ty, &value).unwrap();
        prop_assert_eq!(&schema.decode(&ty, &der, Rules::Der).unwrap(), &value);
        prop_assert_eq!(&schema.decode(&ty, &der, Rules::Ber).unwrap(), &value);
        // every encoding is well-formed for the schema-less dump too
        prop_assert!(ninomae::view::dump(&der).is_ok());
    }

    #[test]
    fn notation_round_trips((schema, ty, value) in top_value()) {
        let text = ninomae::notation::to_notation(&schema, &ty, &value).unwrap();
        let parsed = ninomae::notation::parse_value(&schema, &ty, "Prop", &text);
        prop_assert_eq!(parsed.as_ref(), Ok(&value), "notation: {}", text);
        prop_assert!(ninomae::jer::to_jer(&schema, &ty, &value).is_ok());
    }

    /// DER is canonical: if mangled bytes are accepted at all, they are
    /// exactly the encoding of the value they decode to.
    #[test]
    fn accepted_der_is_canonical(
        (schema, ty, value) in top_value(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..4), 1..4),
    ) {
        let mut bytes = schema.encode(&ty, &value).unwrap();
        for (index, byte, action) in edits {
            if bytes.is_empty() {
                break;
            }
            let i = index.index(bytes.len());
            match action {
                0 => bytes[i] = byte,
                1 => bytes[i] ^= 1 << (byte % 8),
                2 => bytes.insert(i, byte),
                _ => {
                    bytes.remove(i);
                }
            }
        }
        if let Ok(decoded) = schema.decode(&ty, &bytes, Rules::Der) {
            prop_assert_eq!(&schema.encode(&ty, &decoded).unwrap(), &bytes);
        }
        // BER decoding and the dump must not panic either
        let _ = schema.decode(&ty, &bytes, Rules::Ber);
        let _ = ninomae::view::dump(&bytes);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let schema = schema();
        for (_, name) in schema.type_names() {
            let ty = schema.find_type(name).unwrap();
            for rules in [Rules::Der, Rules::Ber] {
                let _ = schema.decode(&ty, &bytes, rules);
            }
        }
        let _ = ninomae::view::dump(&bytes);
        let _ = ninomae::pem::decode_pem_or_binary(&bytes);
    }
}

#[test]
fn nan_round_trips() {
    let schema = schema();
    let ty = schema.find_type("Leaf").unwrap();
    let der = schema
        .encode(
            &ty,
            &Value::Choice("r".into(), Box::new(Value::Real(f64::NAN))),
        )
        .unwrap();
    match schema.decode(&ty, &der, Rules::Der).unwrap() {
        Value::Choice(_, inner) => assert!(matches!(*inner, Value::Real(f) if f.is_nan())),
        other => panic!("unexpected {other:?}"),
    }
}
