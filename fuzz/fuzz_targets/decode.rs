//! Decode arbitrary bytes as every type of two schemas, under BER and DER.
//!
//! Beyond "does not crash", this checks the properties the crate promises:
//! bytes accepted as DER re-encode to exactly themselves, and any decoded
//! value survives value notation and re-encodes without error.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ninomae::{Rules, Schema, Type};
use std::sync::OnceLock;

fn schemas() -> &'static Vec<(Schema, Vec<(String, Type)>)> {
    static SCHEMAS: OnceLock<Vec<(Schema, Vec<(String, Type)>)>> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        let sources = [
            include_str!("../schema.asn1"),
            include_str!("../../tests/data/schemas/rfc5280.asn1"),
        ];
        sources
            .iter()
            .map(|source| {
                let schema = Schema::parse(source).expect("schema loads");
                let types = schema
                    .type_names()
                    .map(|(module, name)| (module.to_string(), Type::reference(module, name)))
                    .collect();
                (schema, types)
            })
            .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = ninomae::view::dump(data);
    let _ = ninomae::pem::decode_pem_or_binary(data);
    for (schema, types) in schemas() {
        for (module, ty) in types {
            if let Ok(value) = schema.decode(ty, data, Rules::Der) {
                let again = schema.encode(ty, &value).expect("a decoded value encodes");
                assert_eq!(again, data, "accepted DER is not canonical");
                let text = ninomae::notation::to_notation(schema, ty, &value).expect("a decoded value prints");
                let parsed = ninomae::notation::parse_value(schema, ty, module, &text)
                    .unwrap_or_else(|e| panic!("printed notation does not parse: {e}\n{text}"));
                let reparsed = schema.encode(ty, &parsed).expect("a parsed value encodes");
                assert_eq!(reparsed, data, "notation changed the value");
                ninomae::jer::to_jer(schema, ty, &value).expect("a decoded value converts to JER");
            }
            if let Ok(value) = schema.decode(ty, data, Rules::Ber) {
                // BER input may hold things DER cannot express (a time that
                // is not in DER form, a non-DER open type), so encoding may
                // fail; if it succeeds, the result must be valid DER.
                if let Ok(der) = schema.encode(ty, &value) {
                    schema.decode(ty, &der, Rules::Der).expect("our encoding is valid DER");
                }
                let _ = ninomae::notation::to_notation(schema, ty, &value);
            }
        }
    }
});
