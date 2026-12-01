//! Conformance of the schema loader against ASN.1 modules published in RFCs.

use ninomae::schema::Kind;
use ninomae::{ErrorKind, Schema};
use std::path::{Path, PathBuf};

fn corpus() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/schemas");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "asn1"))
        .collect();
    files.sort();
    files
}

#[test]
fn rfc_modules_load_and_link() {
    let files = corpus();
    assert_eq!(files.len(), 10);
    let schema = Schema::load_files(&files).unwrap();
    assert_eq!(schema.warnings, Vec::<String>::new());
    assert_eq!(schema.modules.len(), 12);
    assert_eq!(schema.type_names().count(), 342);

    // Every value assignment (mostly object identifiers) evaluates and encodes.
    assert_eq!(schema.values().len(), 236);
    for assignment in schema.values() {
        let (ty, value) = schema
            .evaluate(assignment)
            .unwrap_or_else(|e| panic!("{}: {e}", assignment.name));
        schema.encode(&ty, &value).unwrap();
    }

    // The only unusable types import from modules that are not in the corpus.
    let unusable: Vec<String> = schema
        .unusable_types()
        .into_iter()
        .map(|(module, name, reason)| format!("{module}.{name}: {reason}"))
        .collect();
    assert_eq!(
        unusable,
        [
            "PKIXCMP.PKIBody: p10cr: no module named PKCS-10",
            "PKIXTSP.TimeStampResp: timeStampToken: no module named CryptographicMessageSyntax",
            "PKIXTSP.TimeStampToken: no module named CryptographicMessageSyntax",
        ]
    );
}

#[test]
fn each_rfc_loads_on_its_own() {
    for file in corpus() {
        let schema = Schema::load_files(&[&file]).unwrap_or_else(|e| panic!("{e}"));
        assert!(schema.type_names().count() > 0, "{}", file.display());
    }
}

#[test]
fn same_type_name_in_several_modules() {
    // Both RFC 5280 modules and the CMS module define or import the same
    // names; each module must see its own.
    let schema = Schema::load_files(&corpus()).unwrap();
    assert!(schema
        .find_type("PKIX1Explicit88.AlgorithmIdentifier")
        .is_ok());
    let e = schema.find_type("Attribute").unwrap_err();
    assert_eq!(e.kind, ErrorKind::Schema);
    assert!(e.message.contains("several modules"), "{e}");
    assert!(schema.find_type("Certificate").is_ok());
}

#[test]
fn tagging_environments() {
    let schema = Schema::parse(
        "E DEFINITIONS EXPLICIT TAGS ::= BEGIN T ::= SEQUENCE { a [0] INTEGER, c [1] CHOICE { x NULL } } END
         I DEFINITIONS IMPLICIT TAGS ::= BEGIN T ::= SEQUENCE { a [0] INTEGER, c [1] CHOICE { x NULL } } END
         A DEFINITIONS AUTOMATIC TAGS ::= BEGIN T ::= SEQUENCE { a INTEGER, c CHOICE { x NULL } } END
         D DEFINITIONS ::= BEGIN T ::= SEQUENCE { a [0] INTEGER, c [1] CHOICE { x NULL } } END",
    )
    .unwrap();
    let value = ninomae::notation::parse_value(
        &schema,
        &schema.find_type("E.T").unwrap(),
        "E",
        "{ a 5, c x : NULL }",
    )
    .unwrap();
    let encode = |name: &str| {
        let bytes = schema
            .encode(&schema.find_type(name).unwrap(), &value)
            .unwrap();
        bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
    };
    assert_eq!(encode("E.T"), "3009A003020105A1020500");
    // implicit [0] replaces the INTEGER tag; the CHOICE is tagged explicitly anyway
    assert_eq!(encode("I.T"), "3007800105A1020500");
    // automatic tags: [0] IMPLICIT, [1] (explicit, on a CHOICE), and inside the CHOICE [0] IMPLICIT NULL
    assert_eq!(encode("A.T"), "3007800105A1028000");
    // no default stated means EXPLICIT TAGS
    assert_eq!(encode("D.T"), encode("E.T"));
}

#[test]
fn module_default_applies_to_nested_tags() {
    let source = |default: &str| {
        format!(
            "M DEFINITIONS {default} ::= BEGIN
             T ::= SEQUENCE {{
               inner SEQUENCE {{ n [7] INTEGER, m [8] IMPLICIT INTEGER, e [9] EXPLICIT INTEGER }},
               list SEQUENCE OF [10] INTEGER,
               choice CHOICE {{ x [11] INTEGER }}
             }}
             END"
        )
    };
    let encode = |default: &str| {
        let schema = Schema::parse(&source(default)).unwrap();
        let ty = schema.find_type("T").unwrap();
        let value = ninomae::notation::parse_value(
            &schema,
            &ty,
            "M",
            "{ inner { n 1, m 2, e 3 }, list { 4 }, choice x : 5 }",
        )
        .unwrap();
        let bytes = schema.encode(&ty, &value).unwrap();
        bytes.iter().map(|b| format!("{b:02X}")).collect::<String>()
    };
    let explicit =
        "301B 300D A703020101 880102 A903020103 3005 AA03020104 AB03020105".replace(' ', "");
    let implicit = "3015 300B 870101 880102 A903020103 3003 8A0104 8B0105".replace(' ', "");
    assert_eq!(encode("EXPLICIT TAGS"), explicit);
    assert_eq!(encode(""), explicit);
    assert_eq!(encode("IMPLICIT TAGS"), implicit);
    // AUTOMATIC TAGS: written tags are implicit, and since `inner` has
    // written tags its components are not renumbered.
    let schema = Schema::parse(&source("AUTOMATIC TAGS")).unwrap();
    assert_eq!(schema.unusable_types(), []);
}

#[test]
fn ambiguous_tags_are_reported() {
    let schema = Schema::parse(
        "M DEFINITIONS ::= BEGIN
         C ::= CHOICE { a INTEGER, b INTEGER }
         S ::= SEQUENCE { a INTEGER OPTIONAL, b INTEGER }
         Ok ::= SEQUENCE { a INTEGER OPTIONAL, b BOOLEAN, c INTEGER }
         U ::= SET { a [0] INTEGER, b [0] BOOLEAN }
         O ::= SEQUENCE { a ANY OPTIONAL, b INTEGER }
         END",
    )
    .unwrap();
    let unusable: Vec<String> = schema
        .unusable_types()
        .into_iter()
        .map(|(_, name, reason)| format!("{name}: {reason}"))
        .collect();
    assert_eq!(
        unusable,
        [
            "C: components a and b cannot be told apart: both can start with INTEGER",
            "O: components a and b cannot be told apart: both can start with any tag",
            "S: components a and b cannot be told apart: both can start with INTEGER",
            "U: components a and b cannot be told apart: both can start with [0]",
        ]
    );
}

#[test]
fn schema_errors_are_located() {
    let e = Schema::parse(
        "M DEFINITIONS ::= BEGIN\nA ::= INTEGER\n  B ::= SEQUENCE { a INTEGER,, }\nEND",
    )
    .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Schema);
    assert_eq!(e.position, Some((3, 3)));

    let e = Schema::parse("M DEFINITIONS ::= BEGIN\nA ::= SEQUENCE { a \"unterminated }\nEND")
        .unwrap_err();
    assert_eq!((e.kind, e.position), (ErrorKind::Schema, Some((2, 20))));

    let schema = Schema::parse("M DEFINITIONS ::= BEGIN A ::= SEQUENCE { a Missing } END").unwrap();
    let e = schema
        .decode(
            &schema.find_type("A").unwrap(),
            &[0x30, 0x03, 0x02, 0x01, 0x05],
            ninomae::Rules::Der,
        )
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Schema);
    assert!(e.message.contains("Missing"), "{e}");
}

#[test]
fn unsupported_constructs_do_not_poison_the_module() {
    let schema = Schema::parse(
        "M DEFINITIONS ::= BEGIN
         Good ::= SEQUENCE { a INTEGER }
         Param { T } ::= SEQUENCE { v T }
         Uses ::= SEQUENCE { p EMBEDDED PDV }
         END",
    )
    .unwrap();
    assert!(schema.resolve(&schema.find_type("Good").unwrap()).is_ok());
    let uses = schema.find_type("Uses").unwrap();
    let e = schema
        .decode(&uses, &[0x30, 0x02, 0x05, 0x00], ninomae::Rules::Ber)
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(matches!(
        schema
            .resolve(&schema.find_type("Good").unwrap())
            .unwrap()
            .base
            .kind,
        Kind::Sequence { .. }
    ));
}

#[test]
fn imported_constants_bound_constraints() {
    let schema = Schema::parse(
        "A DEFINITIONS ::= BEGIN max INTEGER ::= 3 END
         B DEFINITIONS ::= BEGIN IMPORTS max FROM A; S ::= UTF8String (SIZE (1..max)) END",
    )
    .unwrap();
    let ty = schema.find_type("S").unwrap();
    assert!(schema.encode(&ty, &ninomae::Value::string("abc")).is_ok());
    assert_eq!(
        schema
            .encode(&ty, &ninomae::Value::string("abcd"))
            .unwrap_err()
            .kind,
        ErrorKind::Constraint
    );
}
