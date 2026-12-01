//! Interoperability: real X.509 certificates decoded with the RFC 5280
//! schema, and cross-checks against the OpenSSL command line tool.
//!
//! Tests that need `openssl` or the system certificate bundle skip
//! themselves, saying so, when those are not available.

use ninomae::{Rules, Schema, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../examples/build_x509.rs"]
mod build_x509;

const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

fn schema() -> Schema {
    build_x509::load_schema(include_str!("data/schemas/rfc5280.asn1")).unwrap()
}

fn have_openssl() -> bool {
    let found = Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !found {
        eprintln!("skipped: the openssl command is not available");
    }
    found
}

fn vendored_certificates() -> Vec<(PathBuf, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/certs");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(files.len() >= 9);
    files
        .into_iter()
        .map(|path| {
            let der = ninomae::pem::decode_pem_or_binary(&std::fs::read(&path).unwrap()).unwrap();
            (path, der)
        })
        .collect()
}

/// Every certificate of a PEM bundle, as DER.
fn bundle_certificates(path: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(path).unwrap();
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|block| {
            ninomae::pem::decode_pem_or_binary(
                format!("-----BEGIN CERTIFICATE-----{block}").as_bytes(),
            )
            .unwrap()
        })
        .collect()
}

/// Strictly decode, re-encode byte for byte, and round-trip through value
/// notation and JER.
fn check_certificate(schema: &Schema, der: &[u8], what: &str) {
    let ty = schema.find_type("Certificate").unwrap();
    let value = schema
        .decode(&ty, der, Rules::Der)
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(
        schema.encode(&ty, &value).unwrap(),
        der,
        "{what}: re-encoding differs"
    );
    let text = ninomae::notation::to_notation(schema, &ty, &value).unwrap();
    let parsed = ninomae::notation::parse_value(schema, &ty, "PKIX1Explicit88", &text)
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(parsed, value, "{what}: value notation does not round-trip");
    let jer = ninomae::jer::to_jer(schema, &ty, &value).unwrap();
    assert!(jer["tbsCertificate"]["serialNumber"].is_number(), "{what}");
}

#[test]
fn vendored_certificates_round_trip_byte_for_byte() {
    let schema = schema();
    for (path, der) in vendored_certificates() {
        check_certificate(&schema, &der, &path.display().to_string());
    }
}

#[test]
fn system_bundle_round_trips_byte_for_byte() {
    if !Path::new(SYSTEM_BUNDLE).exists() {
        eprintln!("skipped: {SYSTEM_BUNDLE} does not exist");
        return;
    }
    let schema = schema();
    let certificates = bundle_certificates(SYSTEM_BUNDLE);
    assert!(
        certificates.len() > 50,
        "only {} certificates",
        certificates.len()
    );
    for (i, der) in certificates.iter().enumerate() {
        check_certificate(&schema, der, &format!("certificate {i} of {SYSTEM_BUNDLE}"));
    }
    eprintln!("{} certificates round-tripped", certificates.len());
}

#[test]
fn decoded_fields_match_openssl() {
    if !have_openssl() {
        return;
    }
    let schema = schema();
    let ty = schema.find_type("Certificate").unwrap();
    for (path, der) in vendored_certificates() {
        let value = schema.decode(&ty, &der, Rules::Der).unwrap();
        let tbs = value.field("tbsCertificate").unwrap();
        let Some(Value::Integer(serial)) = tbs.field("serialNumber") else {
            panic!("no serial number");
        };
        let output = Command::new("openssl")
            .args(["x509", "-noout", "-serial", "-in"])
            .arg(&path)
            .output()
            .unwrap();
        let reported = String::from_utf8(output.stdout).unwrap();
        let reported = reported.trim().trim_start_matches("serial=");
        let expected = num_bigint::BigInt::parse_bytes(reported.as_bytes(), 16).unwrap();
        assert_eq!(serial, &expected, "{}", path.display());
    }
}

/// `(offset, depth, header length, content length)` of every TLV, from
/// `openssl asn1parse`.
fn openssl_structure(der_file: &Path) -> Vec<(usize, usize, usize, usize)> {
    let output = Command::new("openssl")
        .args(["asn1parse", "-inform", "DER", "-in"])
        .arg(der_file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            // "    4:d=1  hl=4 l= 747 cons: SEQUENCE"
            let number = |after: &str| -> usize {
                let rest = &line[line.find(after).unwrap() + after.len()..];
                rest.trim_start()
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap()
            };
            let offset = line.split(':').next().unwrap().trim().parse().unwrap();
            (offset, number("d="), number("hl="), number(" l="))
        })
        .collect()
}

/// The same from this crate's schema-less dump (without expanding
/// encapsulated encodings, which OpenSSL does not do either).
fn our_structure(der: &[u8]) -> Vec<(usize, usize, usize)> {
    ninomae::view::dump_with(der, false)
        .unwrap()
        .lines()
        .map(|line| {
            let (offset, rest) = line.split_once(": ").unwrap();
            let depth = (rest.len() - rest.trim_start().len()) / 2;
            let length = rest[rest.find('(').unwrap() + 1..]
                .split(' ')
                .next()
                .unwrap();
            (
                offset.trim().parse().unwrap(),
                depth,
                length.parse().unwrap(),
            )
        })
        .collect()
}

#[test]
fn tlv_structure_matches_openssl_asn1parse() {
    if !have_openssl() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut certificates: Vec<Vec<u8>> = vendored_certificates()
        .into_iter()
        .map(|(_, der)| der)
        .collect();
    if Path::new(SYSTEM_BUNDLE).exists() {
        certificates.extend(bundle_certificates(SYSTEM_BUNDLE));
    }
    for (i, der) in certificates.iter().enumerate() {
        let file = dir.path().join("cert.der");
        std::fs::write(&file, der).unwrap();
        let theirs: Vec<(usize, usize, usize)> = openssl_structure(&file)
            .into_iter()
            .map(|(offset, depth, _, length)| (offset, depth, length))
            .collect();
        assert_eq!(our_structure(der), theirs, "certificate {i}");
    }
}

#[test]
fn our_encodings_are_read_identically_by_openssl() {
    if !have_openssl() {
        return;
    }
    let schema = Schema::parse(
        "T DEFINITIONS IMPLICIT TAGS ::= BEGIN
         R ::= SEQUENCE {
           n INTEGER, big INTEGER, b BOOLEAN, s UTF8String, p PrintableString,
           o OCTET STRING, bits BIT STRING, id OBJECT IDENTIFIER, e ENUMERATED { x(7) },
           t UTCTime, g GeneralizedTime, tagged [5] EXPLICIT INTEGER, hidden [6] UTF8String,
           list SEQUENCE OF INTEGER, set SET OF INTEGER, nothing NULL,
           long OCTET STRING
         }
         END",
    )
    .unwrap();
    let ty = schema.find_type("R").unwrap();
    let text = format!(
        r#"{{ n -129, big 123456789012345678901234567890, b TRUE, s "héllo", p "Test 1",
             o 'DEADBEEF'H, bits '10110'B, id {{ 1 2 840 113549 1 1 11 }}, e x,
             t "240211120000Z", g "20240211120000.5Z", tagged 5, hidden "h",
             list {{ 3, 2, 1 }}, set {{ 3, 2, 1 }}, nothing NULL, long '{}'H }}"#,
        "AB".repeat(300)
    );
    let value = ninomae::notation::parse_value(&schema, &ty, "T", &text).unwrap();
    let der = schema.encode(&ty, &value).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("value.der");
    std::fs::write(&file, &der).unwrap();

    let theirs = openssl_structure(&file);
    assert_eq!(
        our_structure(&der),
        theirs
            .iter()
            .map(|(o, d, _, l)| (*o, *d, *l))
            .collect::<Vec<_>>()
    );
    // OpenSSL shows the values it read; spot-check the ones it prints.
    let listing = String::from_utf8(
        Command::new("openssl")
            .args(["asn1parse", "-inform", "DER", "-in"])
            .arg(&file)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    for expected in [
        "INTEGER           :-81",
        "INTEGER           :018EE90FF6C373E0EE4E3F0AD2",
        "BOOLEAN           :255",
        "PRINTABLESTRING   :Test 1",
        "OBJECT            :sha256WithRSAEncryption",
        "ENUMERATED        :07",
        "UTCTIME           :240211120000Z",
        "GENERALIZEDTIME   :20240211120000.5Z",
        "[HEX DUMP]:DEADBEEF",
    ] {
        assert!(
            listing.contains(expected),
            "missing {expected:?} in:\n{listing}"
        );
    }
}

#[test]
fn self_signed_certificate_is_accepted_and_verified_by_openssl() {
    if !have_openssl() {
        return;
    }
    let schema = schema();
    let dir = tempfile::tempdir().unwrap();
    let der = build_x509::build_certificate(&schema, dir.path()).unwrap();
    check_certificate(&schema, &der, "generated certificate");

    let pem = dir.path().join("cert.pem");
    std::fs::write(&pem, build_x509::to_pem(&der)).unwrap();
    let text = Command::new("openssl")
        .args(["x509", "-noout", "-text", "-in"])
        .arg(&pem)
        .output()
        .unwrap();
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    // OpenSSL versions differ in whether they put spaces around `=`.
    let text = String::from_utf8(text.stdout).unwrap().replace(" = ", "=");
    assert!(
        text.contains("Issuer: C=ID, O=ninomae, CN=ninomae example CA"),
        "{text}"
    );
    assert!(
        text.contains("Serial Number: 1311768467463790320"),
        "{text}"
    );

    // The signature covers our encoding of the TBSCertificate.
    let verify = Command::new("openssl")
        .arg("verify")
        .arg("-CAfile")
        .arg(&pem)
        .arg(&pem)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
}
