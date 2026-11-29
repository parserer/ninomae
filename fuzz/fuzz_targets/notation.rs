//! Parse arbitrary text as value notation for every type of the schema.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ninomae::{Schema, Type};
use std::sync::OnceLock;

fn schema() -> &'static (Schema, Vec<Type>) {
    static SCHEMA: OnceLock<(Schema, Vec<Type>)> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let schema = Schema::parse(include_str!("../schema.asn1")).expect("schema loads");
        let types = schema
            .type_names()
            .map(|(module, name)| Type::reference(module, name))
            .collect();
        (schema, types)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (schema, types) = schema();
    for ty in types {
        if let Ok(value) = ninomae::notation::parse_value(schema, ty, "Fuzz", text) {
            // Whatever parses must print and parse back to the same value.
            if let Ok(printed) = ninomae::notation::to_notation(schema, ty, &value) {
                let again = ninomae::notation::parse_value(schema, ty, "Fuzz", &printed)
                    .unwrap_or_else(|e| panic!("printed notation does not parse: {e}\n{printed}"));
                // NaN is never equal to itself, so compare the printed forms.
                let reprinted = ninomae::notation::to_notation(schema, ty, &again).expect("prints again");
                assert_eq!(printed, reprinted);
            }
            let _ = schema.encode(ty, &value);
        }
    }
});
