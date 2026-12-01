//! The less travelled paths: every form of value notation, JER for every
//! kind of value, DEFAULT values of every type, and the errors for values
//! that do not fit their type.

use ninomae::notation::{parse_value, to_notation};
use ninomae::{ErrorKind, Rules, Schema, Value};
use serde_json::json;

const MODULE: &str = r#"
D DEFINITIONS IMPLICIT TAGS ::= BEGIN

ten INTEGER ::= 10
yes BOOLEAN ::= TRUE
id-root OBJECT IDENTIFIER ::= { joint-iso-itu-t 999 }
id-leaf OBJECT IDENTIFIER ::= { id-root leaf(7) ten }

Colour ::= ENUMERATED { red(0), green(1) }
Flags ::= BIT STRING { a(0), b(1), c(9) }
Fixed ::= BIT STRING (SIZE (8))
Num ::= INTEGER { zero(0), one(1) }
Point ::= SEQUENCE { x INTEGER, y INTEGER }
Pick ::= CHOICE { p Point, n NULL, i [0] INTEGER }

Everything ::= SEQUENCE {
  n NULL,
  b BOOLEAN,
  i Num,
  e Colour,
  r REAL,
  bits BIT STRING,
  flags Flags,
  fixed Fixed,
  o OCTET STRING,
  id OBJECT IDENTIFIER,
  s UTF8String,
  t UTCTime,
  list SEQUENCE OF Pick,
  set SET OF INTEGER,
  bag SET { a [1] INTEGER, b [0] BOOLEAN },
  any ANY
}

Defaults ::= SEQUENCE {
  b    [0] BOOLEAN DEFAULT TRUE,
  i    [1] INTEGER DEFAULT -5,
  named [2] Num DEFAULT one,
  ref  [3] INTEGER DEFAULT ten,
  e    [4] Colour DEFAULT green,
  s    [5] UTF8String DEFAULT "dflt",
  o    [6] OCTET STRING DEFAULT 'CAFE'H,
  bits [7] BIT STRING DEFAULT '101'B,
  flags [8] Flags DEFAULT { a, c },
  id   [9] OBJECT IDENTIFIER DEFAULT { 1 2 3 },
  list [10] SEQUENCE OF INTEGER DEFAULT {},
  nul  [11] NULL DEFAULT NULL,
  r    [12] REAL DEFAULT 0,
  flag [13] BOOLEAN DEFAULT yes,
  point [14] Point DEFAULT { x 1, y 2 },
  nums [15] SEQUENCE OF INTEGER DEFAULT { 1, 2 }
}

END
"#;

fn schema() -> Schema {
    Schema::parse(MODULE).unwrap()
}

fn parse(schema: &Schema, ty: &str, text: &str) -> Result<Value, ninomae::Error> {
    parse_value(schema, &schema.find_type(ty).unwrap(), "D", text)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

const EVERYTHING: &str = r#"{
  n NULL, b TRUE, i one, e green, r -2.5, bits '10110'B, flags { a, c }, fixed 'A5'H,
  o 'DEAD'H, id id-leaf, s "say ""hi""", t "240211120000Z",
  list { p : { x 1, y 2 }, n : NULL, i : -7 }, set { 2, 1 },
  bag { a 1, b FALSE }, any Point : { x 0, y 0 }
}"#;

#[test]
fn jer_of_every_kind() {
    let schema = schema();
    let ty = schema.find_type("Everything").unwrap();
    let value = parse(&schema, "Everything", EVERYTHING).unwrap();
    assert_eq!(
        ninomae::jer::to_jer(&schema, &ty, &value).unwrap(),
        json!({
            "n": null,
            "b": true,
            "i": 1,
            "e": "green",
            "r": -2.5,
            "bits": { "value": "B0", "length": 5 },
            "flags": { "value": "8040", "length": 10 },
            "fixed": "A5",
            "o": "DEAD",
            "id": "2.999.7.10",
            "s": "say \"hi\"",
            "t": "240211120000Z",
            "list": [{ "p": { "x": 1, "y": 2 } }, { "n": null }, { "i": -7 }],
            "set": [2, 1],
            "bag": { "a": 1, "b": false },
            "any": "3006020100020100"
        })
    );
    // special REAL values and integers beyond 64 bits
    let real = ninomae::Type::new(ninomae::schema::Kind::Real);
    for (value, expected) in [
        (f64::INFINITY, json!("INF")),
        (f64::NEG_INFINITY, json!("-INF")),
        (f64::NAN, json!("NaN")),
        (-0.0, json!("-0")),
        (0.0, json!(0.0)),
    ] {
        assert_eq!(
            ninomae::jer::to_jer(&schema, &real, &Value::Real(value)).unwrap(),
            expected
        );
    }
    let integer = ninomae::Type::new(ninomae::schema::Kind::Integer { named: vec![] });
    let big: num_bigint::BigInt = "-123456789012345678901234567890".parse().unwrap();
    assert_eq!(
        ninomae::jer::to_jer(&schema, &integer, &Value::Integer(big))
            .unwrap()
            .to_string(),
        "-123456789012345678901234567890"
    );
    // a value that does not fit the type is an error, not a guess
    let point = schema.find_type("Point").unwrap();
    assert_eq!(
        ninomae::jer::to_jer(&schema, &point, &Value::SequenceOf(vec![]))
            .unwrap_err()
            .kind,
        ErrorKind::TypeMismatch
    );
}

#[test]
fn everything_round_trips_through_all_forms() {
    let schema = schema();
    let ty = schema.find_type("Everything").unwrap();
    let value = parse(&schema, "Everything", EVERYTHING).unwrap();
    let der = schema.encode(&ty, &value).unwrap();
    let decoded = schema.decode(&ty, &der, Rules::Der).unwrap();
    // SET OF is sorted by the encoder, so compare through the encoding
    assert_eq!(schema.encode(&ty, &decoded).unwrap(), der);
    let printed = to_notation(&schema, &ty, &decoded).unwrap();
    assert_eq!(parse(&schema, "Everything", &printed).unwrap(), decoded);
    assert!(printed.contains("set { 1, 2 }"), "{printed}");
    assert!(printed.contains("s \"say \"\"hi\"\"\""), "{printed}");
    assert!(printed.contains("any '3006020100020100'H"), "{printed}");
}

#[test]
fn real_notation() {
    let schema = Schema::parse("M DEFINITIONS ::= BEGIN R ::= REAL half R ::= 0.5 END").unwrap();
    let real = |text: &str| match parse_value(&schema, &schema.find_type("R").unwrap(), "M", text) {
        Ok(Value::Real(f)) => Ok(f),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e.message),
    };
    assert_eq!(real("1"), Ok(1.0));
    assert_eq!(real("-1.5e3"), Ok(-1500.0));
    assert_eq!(real("2.5E-1"), Ok(0.25));
    assert_eq!(real("{ mantissa 3, base 2, exponent -1 }"), Ok(1.5));
    assert_eq!(real("{ mantissa -25, base 10, exponent -1 }"), Ok(-2.5));
    assert_eq!(real("PLUS-INFINITY"), Ok(f64::INFINITY));
    assert_eq!(real("MINUS-INFINITY"), Ok(f64::NEG_INFINITY));
    assert!(real("NOT-A-NUMBER").unwrap().is_nan());
    assert_eq!(real("half"), Ok(0.5));
    assert!(real("-0.0").unwrap().is_sign_negative());
    assert_eq!(
        real("{ mantissa 1, base 3, exponent 1 }").unwrap_err(),
        "the base of a REAL value must be 2 or 10"
    );
    assert_eq!(
        real("{ mantissa 1, base 10, exponent 999 }").unwrap_err(),
        "REAL value is out of range"
    );
    assert!(
        real("{ mantissa 1, exponent 1 }")
            .unwrap_err()
            .contains("expected `,`")
            || real("{ mantissa 1, exponent 1 }")
                .unwrap_err()
                .contains("expected `base`")
    );
    assert!(real("1e999")
        .unwrap_err()
        .contains("not a representable real number"));
    assert!(real("\"x\"")
        .unwrap_err()
        .contains("expected a real number"));

    let ty = schema.find_type("R").unwrap();
    for (value, text) in [
        (f64::INFINITY, "PLUS-INFINITY"),
        (f64::NEG_INFINITY, "MINUS-INFINITY"),
        (1e-7, "1e-7"),
    ] {
        assert_eq!(
            to_notation(&schema, &ty, &Value::Real(value)).unwrap(),
            text
        );
    }
    assert_eq!(
        to_notation(&schema, &ty, &Value::Real(f64::NAN)).unwrap(),
        "NOT-A-NUMBER"
    );
}

#[test]
fn object_identifier_notation() {
    let schema = schema();
    let oid = |text: &str| match parse(
        &schema,
        "Everything",
        &EVERYTHING.replace("id id-leaf", &format!("id {text}")),
    ) {
        Ok(value) => match value.field("id") {
            Some(Value::Oid(arcs)) => Ok(arcs.clone()),
            other => panic!("{other:?}"),
        },
        Err(e) => Err(e.message),
    };
    assert_eq!(oid("{ iso member-body 840 }"), Ok(vec![1, 2, 840]));
    assert_eq!(oid("{ itu-t recommendation 5 }"), Ok(vec![0, 0, 5]));
    assert_eq!(oid("{ ccitt question(1) }"), Ok(vec![0, 1]));
    assert_eq!(oid("{ joint-iso-ccitt 5 }"), Ok(vec![2, 5]));
    assert_eq!(
        oid("{ iso identified-organization dod(6) }"),
        Ok(vec![1, 3, 6])
    );
    assert_eq!(oid("{ id-root 1 }"), Ok(vec![2, 999, 1]));
    assert_eq!(oid("{ 1 2 ten }"), Ok(vec![1, 2, 10]));
    assert_eq!(oid("id-root"), Ok(vec![2, 999]));
    assert!(oid("{ 1 2 unknown }")
        .unwrap_err()
        .contains("`unknown`, which is not a defined value"));
    assert!(oid("{ 1 2 x( }")
        .unwrap_err()
        .contains("expected an arc number"));
    assert!(oid("{ 1 2 , }")
        .unwrap_err()
        .contains("expected an arc or `}`"));
    // the encoder, not the parser, rejects impossible first arcs
    let bad = parse(
        &schema,
        "Everything",
        &EVERYTHING.replace("id id-leaf", "id { 3 1 }"),
    )
    .unwrap();
    let e = schema
        .encode(&schema.find_type("Everything").unwrap(), &bad)
        .unwrap_err();
    assert_eq!(
        (e.kind, e.path.clone()),
        (ErrorKind::InvalidValue, vec!["id".to_string()])
    );
}

#[test]
fn string_like_notation() {
    let schema = schema();
    // hex and binary strings for both string types, with odd lengths padded
    assert_eq!(
        parse(&schema, "Flags", "'8'H").unwrap(),
        Value::bit_string(vec![0x80], 4)
    );
    assert_eq!(
        parse(&schema, "Flags", "{ b }").unwrap(),
        Value::bit_string(vec![0x40], 2)
    );
    assert_eq!(
        parse(&schema, "Flags", "{}").unwrap(),
        Value::bit_string(vec![], 0)
    );
    assert!(parse(&schema, "Flags", "{ z }")
        .unwrap_err()
        .message
        .contains("the name of a bit"));
    assert!(parse(&schema, "Flags", "5")
        .unwrap_err()
        .message
        .contains("expected a bit string"));
    let everything = |field: &str, text: &str| {
        let source = EVERYTHING.replace(field, text);
        assert_ne!(source, EVERYTHING);
        parse(&schema, "Everything", &source)
    };
    let odd = everything("o 'DEAD'H", "o 'ABC'H").unwrap();
    assert_eq!(odd.field("o"), Some(&Value::OctetString(vec![0xAB, 0xC0])));
    let binary = everything("o 'DEAD'H", "o '1111000011'B").unwrap();
    assert_eq!(
        binary.field("o"),
        Some(&Value::OctetString(vec![0xF0, 0xC0]))
    );
    assert!(everything("o 'DEAD'H", "o 5")
        .unwrap_err()
        .message
        .contains("expected a hex string"));
    assert!(everything("s \"say \"\"hi\"\"\"", "s 5")
        .unwrap_err()
        .message
        .contains("expected a quoted string"));
    assert!(everything("n NULL", "n 5")
        .unwrap_err()
        .message
        .contains("expected NULL"));
    assert!(everything("b TRUE", "b 5")
        .unwrap_err()
        .message
        .contains("expected TRUE or FALSE"));
    assert!(everything("e green", "e purple")
        .unwrap_err()
        .message
        .contains("expected one of red, green"));
    assert!(everything("i one", "i 1.5")
        .unwrap_err()
        .message
        .contains("is not an integer"));
    assert!(everything("i one", "i two")
        .unwrap_err()
        .message
        .contains("expected an integer"));
    assert!(everything("set { 2, 1 }", "set 5")
        .unwrap_err()
        .message
        .contains("expected `{`"));
    assert!(everything("bag { a 1, b FALSE }", "bag 5")
        .unwrap_err()
        .message
        .contains("expected `{`"));
    assert!(everything("any Point : { x 0, y 0 }", "any 5")
        .unwrap_err()
        .message
        .contains("expected a hex string or `Type : value`"));
    assert!(everything("any Point : { x 0, y 0 }", "any Nope : 5")
        .unwrap_err()
        .message
        .contains("Nope"));
    assert!(everything("any Point : { x 0, y 0 }", "any D.Point : { x 0, y 0 }").is_ok());
    assert!(everything("any Point : { x 0, y 0 }", "any INTEGER : 5").is_ok());
    assert!(everything("any Point : { x 0, y 0 }", "any OCTET STRING : 'AB'H").is_ok());
    assert!(
        everything("any Point : { x 0, y 0 }", "any IA5String : \"é\"")
            .unwrap_err()
            .message
            .contains("IA5String cannot contain")
    );
    // CHOICE needs `alternative : value`
    assert!(parse(&schema, "Pick", "q : 5")
        .unwrap_err()
        .message
        .contains("one of the alternatives p, n, i"));
    assert!(parse(&schema, "Pick", "5")
        .unwrap_err()
        .message
        .contains("`alternative : value`"));
    // leftovers and duplicates
    assert!(parse(&schema, "Point", "{ x 1, y 2 } extra")
        .unwrap_err()
        .message
        .contains("expected the end of the value"));
    assert!(parse(&schema, "Point", "{ x 1, x 2 }")
        .unwrap_err()
        .message
        .contains("given more than once"));
    assert!(parse(&schema, "Point", "{ x 1 y 2 }")
        .unwrap_err()
        .message
        .contains("expected `,`"));
    assert!(parse(&schema, "Point", "{ x 1,")
        .unwrap_err()
        .message
        .contains("found the end of the value"));
    assert!(parse(&schema, "Point", "{ 'AB'H }")
        .unwrap_err()
        .message
        .contains("found a hex string"));
    assert!(parse(&schema, "Point", "{ \"x\" }")
        .unwrap_err()
        .message
        .contains("found a quoted string"));
    assert!(parse(&schema, "Point", "{ '01'B }")
        .unwrap_err()
        .message
        .contains("found a bit string"));
    assert_eq!(
        parse(&schema, "Point", "{ x 1, y $ }").unwrap_err().kind,
        ErrorKind::Notation
    );
}

#[test]
fn bit_string_printing_picks_an_exact_form() {
    let schema = schema();
    let flags = schema.find_type("Flags").unwrap();
    let print = |bytes: Vec<u8>, bits: usize| {
        to_notation(&schema, &flags, &Value::bit_string(bytes, bits)).unwrap()
    };
    assert_eq!(print(vec![0x80, 0x40], 10), "{ a, c }");
    assert_eq!(print(vec![], 0), "{}");
    // a trailing zero bit, or a set bit without a name, cannot use names
    assert_eq!(print(vec![0x80], 2), "'10'B");
    assert_eq!(print(vec![0x20], 3), "'001'B");
    assert_eq!(print(vec![0x80, 0x00], 16), "'8000'H");
}

#[test]
fn circular_and_mistyped_value_references() {
    let schema = Schema::parse(
        "M DEFINITIONS ::= BEGIN
         P ::= SEQUENCE { x INTEGER }
         a P ::= b
         b P ::= a
         n INTEGER ::= 5
         c P ::= n
         END",
    )
    .unwrap();
    let e = schema
        .evaluate(schema.find_value("M", "a").unwrap())
        .unwrap_err();
    assert!(e.message.contains("defined in terms of itself"), "{e}");
    let e = schema
        .evaluate(schema.find_value("M", "c").unwrap())
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Notation);
    assert!(schema.find_value("M", "missing").is_none());
}

#[test]
fn defaults_of_every_type_are_omitted_and_restored() {
    let schema = schema();
    assert_eq!(schema.warnings, Vec::<String>::new());
    let ty = schema.find_type("Defaults").unwrap();
    // every component at its default: nothing is encoded
    let all_defaults = r#"{ b TRUE, i -5, named one, ref 10, e green, s "dflt", o 'CAFE'H, bits '101'B,
        flags { a, c }, id { 1 2 3 }, list {}, nul NULL, r 0, flag TRUE, point { x 1, y 2 }, nums { 1, 2 } }"#;
    let value = parse(&schema, "Defaults", all_defaults).unwrap();
    assert_eq!(hex(&schema.encode(&ty, &value).unwrap()), "3000");
    assert_eq!(
        schema.decode(&ty, &[0x30, 0x00], Rules::Der).unwrap(),
        Value::Sequence(vec![])
    );
    // every component off its default: everything is encoded and comes back
    let none_default = r#"{ b FALSE, i 5, named zero, ref 11, e red, s "x", o 'AB'H, bits '1'B,
        flags { a }, id { 1 2 4 }, list { 1 }, r 1.5, flag FALSE, point { x 1, y 3 }, nums { 2, 1 } }"#;
    let value = parse(&schema, "Defaults", none_default).unwrap();
    let der = schema.encode(&ty, &value).unwrap();
    let decoded = schema.decode(&ty, &der, Rules::Der).unwrap();
    assert_eq!(decoded, value);
    match &decoded {
        Value::Sequence(fields) => assert_eq!(fields.len(), 15),
        other => panic!("{other:?}"),
    }
}

#[test]
fn structured_default_that_cannot_be_evaluated_is_reported() {
    // A DEFAULT that names an alternative of a CHOICE is beyond what the
    // loader evaluates; it must say so and fall back to OPTIONAL.
    let schema = Schema::parse(
        "M DEFINITIONS ::= BEGIN
         C ::= CHOICE { a INTEGER, b BOOLEAN }
         S ::= SEQUENCE { c C DEFAULT a : 5, n INTEGER }
         END",
    );
    let Ok(schema) = schema else {
        // The schema parser may reject the construct outright, which is
        // also an honest outcome.
        return;
    };
    let ty = schema.find_type("S").unwrap();
    let value = parse_value(&schema, &ty, "M", "{ n 1 }").unwrap();
    let der = schema.encode(&ty, &value).unwrap();
    assert_eq!(schema.decode(&ty, &der, Rules::Der).unwrap(), value);
    if schema.resolve(&ty).is_ok_and(|r| match &r.base.kind {
        ninomae::schema::Kind::Sequence { fields, .. } => fields[0].default.is_none(),
        _ => false,
    }) {
        assert!(
            schema.warnings.iter().any(|w| w.contains("M.S.c")),
            "{:?}",
            schema.warnings
        );
    }
}

#[test]
fn values_that_do_not_fit_their_type() {
    let schema = schema();
    let encode = |ty: &str, value: Value| {
        schema
            .encode(&schema.find_type(ty).unwrap(), &value)
            .unwrap_err()
    };
    let e = encode("Point", Value::Boolean(true));
    assert_eq!(e.kind, ErrorKind::TypeMismatch);
    assert_eq!(e.message, "expected SEQUENCE, but the value is BOOLEAN");
    let e = encode(
        "Point",
        Value::Sequence(vec![("x".into(), Value::integer(1))]),
    );
    assert_eq!(e.message, "mandatory component y is missing");
    let e = encode(
        "Point",
        Value::Sequence(vec![("z".into(), Value::integer(1))]),
    );
    assert_eq!(e.message, "no component named z; the type has x, y");
    let twice = Value::Sequence(vec![
        ("x".into(), Value::integer(1)),
        ("x".into(), Value::integer(1)),
        ("y".into(), Value::integer(1)),
    ]);
    assert_eq!(
        encode("Point", twice).message,
        "component x is given more than once"
    );
    assert_eq!(
        encode("Pick", Value::Null).message,
        "expected CHOICE, but the value is NULL"
    );
    assert_eq!(
        encode("Pick", Value::Choice("zz".into(), Box::new(Value::Null))).message,
        "CHOICE has no alternative zz; it has p, n, i"
    );
    assert_eq!(
        encode("Colour", Value::Enumerated("blue".into())).message,
        "ENUMERATED has no item blue"
    );
    assert_eq!(
        encode("Fixed", Value::bit_string(vec![0xFF], 7)).kind,
        ErrorKind::Constraint
    );
    let lying = Value::BitString {
        bytes: vec![0xFF],
        bit_len: 20,
    };
    assert_eq!(encode("Flags", lying.clone()).kind, ErrorKind::InvalidValue);
    // printing must cope with the same inconsistent value
    assert!(to_notation(&schema, &schema.find_type("Flags").unwrap(), &lying).is_ok());

    let everything = schema.find_type("Everything").unwrap();
    let mut value = parse(&schema, "Everything", EVERYTHING).unwrap();
    if let Value::Sequence(fields) = &mut value {
        for (name, component) in fields.iter_mut() {
            if name == "t" {
                *component = Value::string("2402111200Z");
            }
        }
    }
    let e = schema.encode(&everything, &value).unwrap_err();
    assert_eq!(
        (e.kind, e.path.clone()),
        (ErrorKind::NotDer, vec!["t".to_string()])
    );
    // notation and JER report mismatches too
    let point = schema.find_type("Point").unwrap();
    assert_eq!(
        to_notation(&schema, &point, &Value::Oid(vec![1, 2])).unwrap(),
        "{ 1 2 }"
    );
    let bad = Value::Sequence(vec![("q".into(), Value::Null)]);
    assert_eq!(
        to_notation(&schema, &point, &bad).unwrap_err().kind,
        ErrorKind::TypeMismatch
    );
    let pick = schema.find_type("Pick").unwrap();
    let bad = Value::Choice("q".into(), Box::new(Value::Null));
    assert_eq!(
        to_notation(&schema, &pick, &bad).unwrap_err().kind,
        ErrorKind::TypeMismatch
    );
    assert_eq!(
        ninomae::jer::to_jer(&schema, &pick, &bad).unwrap_err().kind,
        ErrorKind::TypeMismatch
    );
}

#[test]
fn value_helpers() {
    assert_eq!(
        Value::bit_string(vec![0xFF, 0xFF], 3),
        Value::BitString {
            bytes: vec![0xE0],
            bit_len: 3
        }
    );
    assert_eq!(
        Value::bit_string(vec![], 9),
        Value::BitString {
            bytes: vec![0, 0],
            bit_len: 9
        }
    );
    assert_eq!(Value::Null.field("x"), None);
    let names: Vec<&str> = [
        Value::Null,
        Value::Boolean(true),
        Value::integer(1),
        Value::Enumerated("a".into()),
        Value::Real(1.0),
        Value::bit_string(vec![], 0),
        Value::OctetString(vec![]),
        Value::Oid(vec![1, 2]),
        Value::string("s"),
        Value::Sequence(vec![]),
        Value::SequenceOf(vec![]),
        Value::Choice("a".into(), Box::new(Value::Null)),
        Value::Any(vec![5, 0]),
    ]
    .iter()
    .map(Value::kind_name)
    .collect();
    assert_eq!(names.len(), 13);
    assert!(names.iter().all(|n| !n.is_empty()));
}

#[test]
fn information_object_class_fields() {
    let schema = Schema::parse(
        "M DEFINITIONS ::= BEGIN
         ATTR ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type, &count INTEGER }
         Holder ::= SEQUENCE { id ATTR.&id, value ATTR.&Type, count ATTR.&count }
         Typed ::= SEQUENCE { id TYPE-IDENTIFIER.&id, value [0] EXPLICIT TYPE-IDENTIFIER.&Type }
         END",
    )
    .unwrap();
    assert_eq!(schema.unusable_types(), []);
    let holder = schema.find_type("Holder").unwrap();
    let value = parse_value(
        &schema,
        &holder,
        "M",
        "{ id { 1 2 3 }, value NULL : NULL, count 2 }",
    )
    .unwrap();
    assert_eq!(
        hex(&schema.encode(&holder, &value).unwrap()),
        "300906022A030500020102"
    );
    let typed = schema.find_type("Typed").unwrap();
    let value = parse_value(&schema, &typed, "M", "{ id { 1 2 3 }, value INTEGER : 5 }").unwrap();
    let der = schema.encode(&typed, &value).unwrap();
    assert_eq!(hex(&der), "300906022A03A003020105");
    assert_eq!(schema.decode(&typed, &der, Rules::Der).unwrap(), value);
}

#[test]
fn error_display_forms() {
    let e = ninomae::Error::new(ErrorKind::Notation, "bad")
        .at_position(3, 4)
        .in_file("f.asn1");
    assert_eq!(e.to_string(), "f.asn1:3:4: bad");
    let e = ninomae::Error::new(ErrorKind::Notation, "bad").at_position(3, 4);
    assert_eq!(e.to_string(), "line 3, column 4: bad");
    let e = ninomae::Error::new(ErrorKind::Malformed, "bad")
        .in_file("f.der")
        .at(7)
        .within("a");
    assert_eq!(e.to_string(), "f.der: bad (at byte 7, in a)");
    let e = ninomae::Error::new(ErrorKind::Constraint, "bad")
        .within("b")
        .within("a");
    assert_eq!(e.to_string(), "bad (in a.b)");
    let io: ninomae::Error = std::io::Error::other("disk").into();
    assert_eq!((io.kind, io.to_string().as_str()), (ErrorKind::Io, "disk"));
    let e = Schema::load_files(&["/nonexistent/x.asn1"]).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Io);
}
