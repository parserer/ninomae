//! End-to-end tests of schema loading, value notation and the codec against
//! hand-checked encodings.

use ninomae::{ErrorKind, Rules, Schema, Value};

const MODULE: &str = r#"
Test DEFINITIONS IMPLICIT TAGS ::= BEGIN

ub-name INTEGER ::= 10
id-test OBJECT IDENTIFIER ::= { iso member-body(2) 840 }
id-leaf OBJECT IDENTIFIER ::= { id-test 113549 1 }

Version ::= INTEGER { v1(0), v2(1), v3(2) }
Colour ::= ENUMERATED { red(0), green(1), blue(5) }
Flags ::= BIT STRING { read(0), write(1), exec(2) }
Small ::= INTEGER (0..255)

Point ::= SEQUENCE { x INTEGER, y INTEGER }

Shape ::= CHOICE {
  point [0] Point,
  label [1] UTF8String,
  nested [2] Shape,
  nothing NULL
}

Record ::= [APPLICATION 1] SEQUENCE {
  version   [0] EXPLICIT Version DEFAULT v1,
  name      UTF8String (SIZE (1..ub-name)),
  colour    Colour OPTIONAL,
  flags     Flags DEFAULT {},
  small     [3] Small OPTIONAL,
  shape     [4] Shape,
  critical  BOOLEAN DEFAULT FALSE,
  payload   ANY OPTIONAL
}

Bag ::= SET { a [1] INTEGER, b [0] BOOLEAN OPTIONAL, c UTF8String }
Numbers ::= SET OF INTEGER
Points ::= SEQUENCE OF Point
Ext ::= SEQUENCE { a INTEGER, ..., b BOOLEAN }
Wrapper ::= [5] EXPLICIT Point
When ::= SEQUENCE { utc UTCTime, gen GeneralizedTime }
Text ::= SEQUENCE { p PrintableString, i IA5String, b BMPString, r REAL, o OCTET STRING, id OBJECT IDENTIFIER }

origin Point ::= { x 0, y 0 }
rec Record ::= {
  version v3,
  name "hi",
  colour blue,
  flags { read, exec },
  small 200,
  shape point : origin,
  critical TRUE
}
minimal Record ::= { name "x", shape nothing : NULL }
points Points ::= { origin, { x 1, y -1 } }
leaf OBJECT IDENTIFIER ::= id-leaf
big INTEGER ::= 1234567890123456789012345678901234567890123456789

END
"#;

fn schema() -> Schema {
    Schema::parse(MODULE).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Encode a value written in value notation as the named type.
fn enc(schema: &Schema, ty: &str, notation: &str) -> String {
    let ty = schema.find_type(ty).unwrap();
    let value = ninomae::notation::parse_value(schema, &ty, "Test", notation).unwrap();
    hex(&schema.encode(&ty, &value).unwrap())
}

fn named_value(schema: &Schema, name: &str) -> (ninomae::Type, Value) {
    let assignment = schema.find_value("Test", name).unwrap();
    schema.evaluate(assignment).unwrap()
}

#[test]
fn schema_has_no_warnings_and_lists_types() {
    let schema = schema();
    assert_eq!(schema.warnings, Vec::<String>::new());
    let names: Vec<&str> = schema.type_names().map(|(_, n)| n).collect();
    assert!(names.contains(&"Record"));
    assert!(!names.iter().any(|n| n.starts_with("Ninomae")));
}

#[test]
fn known_encodings() {
    let s = schema();
    assert_eq!(enc(&s, "Point", "{ x 1, y -1 }"), "30060201010201FF");
    assert_eq!(enc(&s, "Version", "v3"), "020102");
    assert_eq!(enc(&s, "Version", "200"), "020200C8");
    assert_eq!(enc(&s, "Colour", "blue"), "0A0105");
    // named bits: trailing zero bits are dropped
    assert_eq!(enc(&s, "Flags", "{ read, exec }"), "030205A0");
    assert_eq!(enc(&s, "Flags", "'1010'B"), "030205A0");
    assert_eq!(enc(&s, "Flags", "{}"), "030100");
    // implicit tag on a SEQUENCE keeps the constructed bit
    assert_eq!(enc(&s, "Shape", "point : { x 1, y 2 }"), "A006020101020102");
    assert_eq!(enc(&s, "Shape", "label : \"ab\""), "81026162");
    // an implicit tag on a CHOICE becomes explicit
    assert_eq!(enc(&s, "Shape", "nested : nothing : NULL"), "A2020500");
    assert_eq!(enc(&s, "Wrapper", "{ x 1, y 2 }"), "A5083006020101020102");
    // SET components are sorted by tag, SET OF elements by encoding
    assert_eq!(
        enc(&s, "Bag", "{ a 1, b TRUE, c \"z\" }"),
        "31 09 0C017A 8001FF 810101".replace(' ', "")
    );
    assert_eq!(
        enc(&s, "Numbers", "{ 300, 1, -1, 2 }"),
        "310D 020101 020102 0201FF 0202012C".replace(' ', "")
    );
}

#[test]
fn record_value_assignments() {
    let s = schema();
    let (ty, value) = named_value(&s, "rec");
    let der = s.encode(&ty, &value).unwrap();
    assert_eq!(
        hex(&der),
        "6121 A003020102 0C026869 0A0105 030205A0 8302 00C8 A408 A006020100020100 0101FF"
            .replace(' ', "")
    );
    assert_eq!(s.decode(&ty, &der, Rules::Der).unwrap(), value);

    // defaults are omitted
    let (ty, value) = named_value(&s, "minimal");
    let der = s.encode(&ty, &value).unwrap();
    assert_eq!(hex(&der), "6107 0C0178 A4020500".replace(' ', ""));
    assert_eq!(s.decode(&ty, &der, Rules::Der).unwrap(), value);

    let (ty, value) = named_value(&s, "points");
    assert_eq!(
        hex(&s.encode(&ty, &value).unwrap()),
        "3010 3006020100020100 30060201010201FF".replace(' ', "")
    );
    let (ty, value) = named_value(&s, "leaf");
    assert_eq!(hex(&s.encode(&ty, &value).unwrap()), "06072A864886F70D01");
    assert_eq!(value, Value::Oid(vec![1, 2, 840, 113549, 1]));
    let (ty, value) = named_value(&s, "big");
    let der = s.encode(&ty, &value).unwrap();
    assert_eq!(s.decode(&ty, &der, Rules::Der).unwrap(), value);
    assert_eq!(der.len(), 2 + 21);
}

#[test]
fn explicitly_encoded_default_is_ber_but_not_der() {
    let s = schema();
    let ty = s.find_type("Record").unwrap();
    // critical FALSE written out
    let bytes = unhex("610A 0C0178 A4020500 010100");
    assert_eq!(
        s.decode(&ty, &bytes, Rules::Der).unwrap_err().kind,
        ErrorKind::NotDer
    );
    let value = s.decode(&ty, &bytes, Rules::Ber).unwrap();
    assert_eq!(value.field("critical"), Some(&Value::Boolean(false)));
    // re-encoding normalizes to DER
    assert_eq!(hex(&s.encode(&ty, &value).unwrap()), "61070C0178A4020500");
}

#[test]
fn der_strictness() {
    let s = schema();
    let cases: [(&str, &str, ErrorKind); 12] = [
        ("Version", "02020005", ErrorKind::NotDer), // non-minimal integer
        ("Version", "0200", ErrorKind::Malformed),  // empty integer
        ("Point", "3080020101020102 0000", ErrorKind::NotDer), // indefinite length
        ("Point", "308106020101020102", ErrorKind::NotDer), // long-form length
        ("Record", "6107 0C0178 A4020500 00", ErrorKind::TrailingData),
        ("Bag", "3106 810101 0C017A", ErrorKind::NotDer), // SET out of order
        ("Numbers", "3106 020102 020101", ErrorKind::NotDer), // SET OF unsorted
        ("Flags", "030205A1", ErrorKind::NotDer),         // nonzero padding bits
        ("Flags", "030208A0", ErrorKind::Malformed),      // unused-bits count above 7
        (
            "When",
            "301E 170B3234303231313132303 05A 180F32303234303231313132303030305A",
            ErrorKind::NotDer,
        ),
        ("Shape", "A180 0C026162 0000", ErrorKind::NotDer),
        ("Colour", "0A0103", ErrorKind::InvalidValue),
    ];
    for (i, (ty, bytes, kind)) in cases.iter().enumerate() {
        let ty_ = s.find_type(ty).unwrap();
        let result = s.decode(&ty_, &unhex(bytes), Rules::Der);
        assert_eq!(result.unwrap_err().kind, *kind, "case {i}: {ty} {bytes}");
    }
    // BOOLEAN TRUE must be FF in DER
    let bag = s.find_type("Bag").unwrap();
    assert_eq!(
        s.decode(&bag, &unhex("3109 0C017A 800101 810101"), Rules::Der)
            .unwrap_err()
            .kind,
        ErrorKind::NotDer
    );
    // named BIT STRING with trailing zero bits
    let flags = s.find_type("Flags").unwrap();
    assert_eq!(
        s.decode(&flags, &unhex("030204A0"), Rules::Der)
            .unwrap_err()
            .kind,
        ErrorKind::NotDer
    );
}

#[test]
fn ber_forms_are_accepted_and_normalized() {
    let s = schema();
    let point = s.find_type("Point").unwrap();
    let canonical = unhex("3006020101020102");
    for bytes in [
        "3080020101020102 0000",
        "308106020101020102",
        "3008 02020001 02020002",
    ] {
        let value = s.decode(&point, &unhex(bytes), Rules::Ber).unwrap();
        assert_eq!(s.encode(&point, &value).unwrap(), canonical, "{bytes}");
    }
    // constructed, indefinite-length UTF8String inside an implicit tag
    let shape = s.find_type("Shape").unwrap();
    let value = s
        .decode(
            &shape,
            &unhex("A180 040161 2480 040162 0000 0000"),
            Rules::Ber,
        )
        .unwrap();
    assert_eq!(
        value,
        Value::Choice("label".into(), Box::new(Value::string("ab")))
    );
    // constructed BIT STRING
    let flags = s.find_type("Flags").unwrap();
    let value = s
        .decode(&flags, &unhex("2380 030200A0 0000"), Rules::Ber)
        .unwrap();
    assert_eq!(value, Value::bit_string(vec![0xA0], 8));
    // SET in any order
    let bag = s.find_type("Bag").unwrap();
    let value = s
        .decode(&bag, &unhex("3106 810101 0C017A"), Rules::Ber)
        .unwrap();
    assert_eq!(hex(&s.encode(&bag, &value).unwrap()), "31060C017A810101");
}

#[test]
fn errors_carry_offset_and_path() {
    let s = schema();
    let points = s.find_type("Points").unwrap();
    // second point has a BOOLEAN where y should be
    let e = s
        .decode(
            &points,
            &unhex("3010 3006020100020100 30060201010101FF"),
            Rules::Der,
        )
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::UnexpectedTag);
    assert_eq!(e.offset, Some(15));
    assert_eq!(e.path, ["[1]"]);
    assert_eq!(
        e.to_string(),
        "expected component y, found tag BOOLEAN (at byte 15, in [1])"
    );
    let record = s.find_type("Record").unwrap();
    let e = s
        .decode(&record, &unhex("6103 0C0178"), Rules::Der)
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Truncated);
    assert!(e.message.contains("shape"), "{e}");
}

#[test]
fn constraints_are_enforced_both_ways() {
    let s = schema();
    let small = s.find_type("Small").unwrap();
    assert_eq!(
        s.encode(&small, &Value::integer(256)).unwrap_err().kind,
        ErrorKind::Constraint
    );
    assert_eq!(
        s.decode(&small, &unhex("0202 0100"), Rules::Der)
            .unwrap_err()
            .kind,
        ErrorKind::Constraint
    );
    let record = s.find_type("Record").unwrap();
    let value = ninomae::notation::parse_value(
        &s,
        &record,
        "Test",
        r#"{ name "elevenchars", shape nothing : NULL }"#,
    )
    .unwrap();
    let e = s.encode(&record, &value).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Constraint);
    assert_eq!(e.path, ["name"]);
}

#[test]
fn extensible_sequence_skips_unknown_additions() {
    let s = schema();
    let ext = s.find_type("Ext").unwrap();
    let value = s
        .decode(&ext, &unhex("3009 020101 0101FF 0C0161"), Rules::Der)
        .unwrap();
    assert_eq!(value.field("b"), Some(&Value::Boolean(true)));
    // the extension addition may be absent
    s.decode(&ext, &unhex("3003 020101"), Rules::Der).unwrap();
    let point = s.find_type("Point").unwrap();
    assert_eq!(
        s.decode(&point, &unhex("3009 020101 020102 0C0161"), Rules::Der)
            .unwrap_err()
            .kind,
        ErrorKind::TrailingData
    );
}

#[test]
fn notation_round_trip() {
    let s = schema();
    let (ty, value) = named_value(&s, "rec");
    let text = ninomae::notation::to_notation(&s, &ty, &value).unwrap();
    assert_eq!(
        text,
        "{\n  version v3,\n  name \"hi\",\n  colour blue,\n  flags { read, exec },\n  small 200,\n  shape point : { x 0, y 0 },\n  critical TRUE\n}"
    );
    assert_eq!(
        ninomae::notation::parse_value(&s, &ty, "Test", &text).unwrap(),
        value
    );

    let text_ty = s.find_type("Text").unwrap();
    let source = r#"{ p "A b", i "a""b", b "h☺", r -1.5e3, o 'DEADBEEF'H, id { 2 999 3 } }"#;
    let value = ninomae::notation::parse_value(&s, &text_ty, "Test", source).unwrap();
    let der = s.encode(&text_ty, &value).unwrap();
    let decoded = s.decode(&text_ty, &der, Rules::Der).unwrap();
    assert_eq!(decoded, value);
    let printed = ninomae::notation::to_notation(&s, &text_ty, &decoded).unwrap();
    assert_eq!(
        ninomae::notation::parse_value(&s, &text_ty, "Test", &printed).unwrap(),
        value
    );
}

#[test]
fn notation_errors_have_positions() {
    let s = schema();
    let point = s.find_type("Point").unwrap();
    let e = ninomae::notation::parse_value(&s, &point, "Test", "{ x 1,\n  z 2 }").unwrap_err();
    assert_eq!(e.kind, ErrorKind::Notation);
    assert_eq!(e.position, Some((2, 3)));
    assert!(e.message.contains("no component named `z`"), "{e}");
    let e = ninomae::notation::parse_value(&s, &point, "Test", "{ x 1 }").unwrap_err();
    assert!(
        e.message.contains("mandatory component `y` is missing"),
        "{e}"
    );
    let e = ninomae::notation::parse_value(&s, &point, "Test", "{ x TRUE, y 1 }").unwrap_err();
    assert_eq!(
        (e.position, e.path.clone()),
        (Some((1, 5)), vec!["x".to_string()])
    );
}

#[test]
fn open_type_values() {
    let s = schema();
    let record = s.find_type("Record").unwrap();
    for payload in ["'0500'H", "NULL : NULL", "Point : { x 1, y 2 }"] {
        let text = format!(r#"{{ name "x", shape nothing : NULL, payload {payload} }}"#);
        let value = ninomae::notation::parse_value(&s, &record, "Test", &text).unwrap();
        let der = s.encode(&record, &value).unwrap();
        assert_eq!(
            s.decode(&record, &der, Rules::Der).unwrap(),
            value,
            "{payload}"
        );
    }
    let bad = ninomae::notation::parse_value(
        &s,
        &record,
        "Test",
        r#"{ name "x", shape nothing : NULL, payload '05'H }"#,
    )
    .unwrap();
    assert!(s.encode(&record, &bad).is_err());
}
