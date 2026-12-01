//! Build a self-signed X.509 certificate from ASN.1 value notation.
//!
//! The certificate is described in value notation against the RFC 5280
//! schema and encoded by this crate. Key generation and the signature are
//! delegated to the `openssl` command, which must be on the PATH: this crate
//! does no cryptography.
//!
//! ```sh
//! cargo run --example build_x509 > cert.pem && openssl x509 -in cert.pem -noout -text
//! ```

use base64::Engine;
use ninomae::{Rules, Schema, Value};
use std::path::Path;
use std::process::Command;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn openssl(args: &[&str]) -> Outcome<Vec<u8>> {
    let output = Command::new("openssl").args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "openssl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(output.stdout)
}

/// Create a P-256 key in `dir` and return a certificate for it, signed with
/// that same key, as DER.
pub fn build_certificate(schema: &Schema, dir: &Path) -> Outcome<Vec<u8>> {
    let key = dir.join("key.pem");
    let key = key.to_str().ok_or("temporary path is not UTF-8")?;
    openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        key,
    ])?;

    // The public key comes from OpenSSL as a DER SubjectPublicKeyInfo; decode
    // it so it can be placed in the certificate as a value.
    let spki_der = openssl(&["pkey", "-in", key, "-pubout", "-outform", "DER"])?;
    let spki_type = schema.find_type("SubjectPublicKeyInfo")?;
    let spki = schema.decode(&spki_type, &spki_der, Rules::Der)?;
    let spki_text = ninomae::notation::to_notation(schema, &spki_type, &spki)?;

    let name = r#"rdnSequence : {
        { { type { 2 5 4 6 }, value PrintableString : "ID" } },
        { { type { 2 5 4 10 }, value UTF8String : "ninomae" } },
        { { type { 2 5 4 3 }, value UTF8String : "ninomae example CA" } }
    }"#;
    let tbs_text = format!(
        r#"{{
            version v3,
            serialNumber 1311768467463790320,
            signature {{ algorithm ecdsa-with-SHA256 }},
            issuer {name},
            validity {{ notBefore utcTime : "240101000000Z", notAfter utcTime : "491231235959Z" }},
            subject {name},
            subjectPublicKeyInfo {spki_text}
        }}"#
    );
    let tbs_type = schema.find_type("TBSCertificate")?;
    // ecdsa-with-SHA256 is not part of RFC 5280, so define it alongside.
    let tbs = ninomae::notation::parse_value(schema, &tbs_type, "Example", &tbs_text)?;
    let tbs_der = schema.encode(&tbs_type, &tbs)?;

    let tbs_file = dir.join("tbs.der");
    std::fs::write(&tbs_file, &tbs_der)?;
    let signature = openssl(&[
        "dgst",
        "-sha256",
        "-sign",
        key,
        tbs_file.to_str().ok_or("temporary path is not UTF-8")?,
    ])?;

    let certificate = Value::Sequence(vec![
        ("tbsCertificate".into(), tbs.clone()),
        (
            "signatureAlgorithm".into(),
            tbs.field("signature")
                .ok_or("missing signature algorithm")?
                .clone(),
        ),
        (
            // RFC 5280 calls this component signatureValue; the 1988-syntax
            // module used here names it signature.
            "signature".into(),
            Value::bit_string(signature.clone(), signature.len() * 8),
        ),
    ]);
    Ok(schema.encode(&schema.find_type("Certificate")?, &certificate)?)
}

/// RFC 5280 plus a module holding the one OID it lacks.
pub fn load_schema(rfc5280: &str) -> Outcome<Schema> {
    let extra = "Example DEFINITIONS ::= BEGIN\n\
                 ecdsa-with-SHA256 OBJECT IDENTIFIER ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) signatures(4) 3 2 }\n\
                 END\n";
    Ok(Schema::load(&[
        ninomae::schema::Source {
            name: Some("rfc5280.asn1"),
            text: rfc5280,
        },
        ninomae::schema::Source {
            name: Some("example.asn1"),
            text: extra,
        },
    ])?)
}

pub fn to_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[allow(dead_code)]
fn main() -> std::process::ExitCode {
    let run = || -> Outcome<String> {
        let schema = load_schema(include_str!("../tests/data/schemas/rfc5280.asn1"))?;
        let dir = std::env::temp_dir().join(format!("ninomae-build-x509-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let result = build_certificate(&schema, &dir);
        std::fs::remove_dir_all(&dir)?;
        Ok(to_pem(&result?))
    };
    match run() {
        Ok(pem) => {
            print!("{pem}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
