//! Conversion from `rasn-compiler`'s intermediate representation.

use super::*;
use rasn_compiler::prelude::ir::{
    ASN1Type, ASN1Value, AsnTag, CharacterStringType, Constraint, ElementOrSetOperation,
    ObjectClassDefn, Optionality, SequenceOrSet, SetOperator, SubtypeElements, TagClass,
};
use rasn_compiler::prelude::{
    Backend, CompilerError, ExtensibilityEnvironment, GeneratedModule, GeneratorError,
    LexerErrorType, TaggingEnvironment, ToplevelDefinition,
};
use rasn_compiler::Compiler;
use std::cell::RefCell;

thread_local! {
    static CAPTURED: RefCell<Vec<ToplevelDefinition>> = const { RefCell::new(Vec::new()) };
}

/// A compiler backend that generates nothing and keeps the validated
/// definitions instead.
#[derive(Default)]
struct Capture;

impl Backend for Capture {
    type Config = ();
    const FILE_EXTENSION: &'static str = "";

    fn generate_module(
        &mut self,
        definitions: Vec<ToplevelDefinition>,
    ) -> std::result::Result<GeneratedModule, GeneratorError> {
        CAPTURED.with(|c| c.borrow_mut().extend(definitions));
        Ok(GeneratedModule::empty())
    }

    fn generate(&self, _: ToplevelDefinition) -> std::result::Result<String, GeneratorError> {
        Ok(String::new())
    }

    fn config(&self) -> &Self::Config {
        &()
    }

    fn from_config(_: Self::Config) -> Self {
        Capture
    }

    fn new(_: Self::Config, _: TaggingEnvironment, _: ExtensibilityEnvironment) -> Self {
        Capture
    }
}

fn run_compiler(
    texts: &[&str],
) -> std::result::Result<(Vec<ToplevelDefinition>, Vec<String>), CompilerError> {
    CAPTURED.with(|c| c.borrow_mut().clear());
    let mut texts = texts.iter();
    let Some(first) = texts.next() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut compiler = Compiler::<Capture, _>::new().add_asn_literal(*first);
    for text in texts {
        compiler = compiler.add_asn_literal(*text);
    }
    let result = compiler.compile_to_string();
    let definitions = CAPTURED.with(|c| std::mem::take(&mut *c.borrow_mut()));
    let result = result?;
    Ok((
        definitions,
        result.warnings.iter().map(|w| w.to_string()).collect(),
    ))
}

fn schema_error(e: &CompilerError, file: Option<&str>) -> Error {
    let mut error = match e {
        CompilerError::Lexer(lexer) => match &lexer.kind {
            LexerErrorType::MatchingError(report) => {
                let reason = report.reason.trim();
                let message = if reason.is_empty() {
                    "ASN.1 syntax error".to_string()
                } else {
                    format!("ASN.1 syntax error: {reason}")
                };
                Error::new(ErrorKind::Schema, message).at_position(report.line, report.column)
            }
            _ => Error::new(ErrorKind::Schema, lexer.to_string()),
        },
        other => Error::new(ErrorKind::Schema, other.to_string()),
    };
    if let Some(file) = file {
        error = error.in_file(file);
    }
    error
}

pub(super) fn load(sources: &[Source<'_>]) -> Result<Schema> {
    let mut known_types = std::collections::BTreeSet::new();
    for s in sources {
        let names = source::defined_types(s.text).map_err(|e| with_file(e, s.name))?;
        known_types.extend(names);
    }
    let mut counter = 0;
    let mut prepared = Vec::new();
    let mut values = Vec::new();
    for s in sources {
        let p = source::prepare(s.text, s.name, &known_types, &mut counter)
            .map_err(|e| with_file(e, s.name))?;
        values.extend(p.values);
        prepared.push(p.text);
    }
    let texts: Vec<&str> = prepared.iter().map(String::as_str).collect();
    let (definitions, warnings) = match run_compiler(&texts) {
        Ok(ok) => ok,
        Err(e) => {
            // Syntax errors do not say which source they are in: find out by
            // parsing each source on its own.
            for (text, s) in texts.iter().zip(sources) {
                if let Err(single) = run_compiler(&[text]) {
                    if matches!(single, CompilerError::Lexer(_)) {
                        return Err(schema_error(&single, s.name));
                    }
                }
            }
            return Err(schema_error(&e, None));
        }
    };

    let mut schema = Schema {
        modules: BTreeMap::new(),
        values,
        warnings,
    };
    let classes: BTreeMap<String, ObjectClassDefn> = definitions
        .iter()
        .filter_map(|d| match d {
            ToplevelDefinition::Class(c) => Some((c.name.clone(), c.definition.clone())),
            _ => None,
        })
        .collect();

    for definition in &definitions {
        let ToplevelDefinition::Type(t) = definition else {
            continue;
        };
        let Some(header) = &t.module_header else {
            continue;
        };
        let header = header.borrow();
        let module = schema
            .modules
            .entry(header.name.clone())
            .or_insert_with(|| Module {
                name: header.name.clone(),
                types: BTreeMap::new(),
                imports: header
                    .imports
                    .iter()
                    .flat_map(|import| {
                        let from = import.global_module_reference.module_reference.clone();
                        import
                            .types
                            .iter()
                            .map(move |symbol| (symbol.clone(), from.clone()))
                    })
                    .collect(),
            });
        let context = Context {
            automatic: header.tagging_environment == TaggingEnvironment::Automatic,
            module: &header.name,
            classes: &classes,
        };
        let mut ty = if t.parameterization.is_some() {
            Type::new(Kind::Unsupported(format!(
                "{} is a parameterized type, which is not supported",
                t.name
            )))
        } else {
            context.convert(&t.ty, &t.name)
        };
        if let Some(tag) = &t.tag {
            ty.tags.insert(0, tag_spec(tag));
        }
        module.types.insert(t.name.clone(), ty);
    }
    // Modules that define only values still need an entry.
    for name in schema
        .values
        .iter()
        .map(|v| v.module.clone())
        .collect::<Vec<_>>()
    {
        schema
            .modules
            .entry(name.clone())
            .or_insert_with(|| Module {
                name,
                ..Module::default()
            });
    }

    // Defaults can only be evaluated once every type is known.
    let snapshot = schema.clone();
    let mut warnings = Vec::new();
    for module in schema.modules.values_mut() {
        let module_name = module.name.clone();
        for (name, ty) in module.types.iter_mut() {
            fix_defaults(ty, &snapshot, &module_name, name, &mut warnings);
        }
    }
    schema.warnings.extend(warnings);
    Ok(schema)
}

fn with_file(e: Error, file: Option<&str>) -> Error {
    match file {
        Some(file) => e.in_file(file),
        None => e,
    }
}

fn tag_spec(tag: &AsnTag) -> TagSpec {
    TagSpec {
        tag: Tag {
            class: match tag.tag_class {
                TagClass::Universal => Class::Universal,
                TagClass::Application => Class::Application,
                TagClass::Private => Class::Private,
                TagClass::ContextSpecific => Class::Context,
            },
            number: u32::try_from(tag.id).unwrap_or(u32::MAX),
        },
        explicit: tag.environment == TaggingEnvironment::Explicit,
    }
}

struct Context<'a> {
    automatic: bool,
    module: &'a str,
    classes: &'a BTreeMap<String, ObjectClassDefn>,
}

impl Context<'_> {
    fn convert(&self, ty: &ASN1Type, what: &str) -> Type {
        let unsupported = |construct: &str| {
            Type::new(Kind::Unsupported(format!(
                "{what} uses {construct}, which is not supported"
            )))
        };
        let (kind, constraints): (Kind, &[Constraint]) = match ty {
            ASN1Type::Null => (Kind::Null, &[]),
            ASN1Type::Boolean(b) => (Kind::Boolean, &b.constraints),
            ASN1Type::Integer(i) => (
                Kind::Integer {
                    named: i
                        .distinguished_values
                        .iter()
                        .flatten()
                        .map(|d| (d.name.clone(), BigInt::from(d.value)))
                        .collect(),
                },
                &i.constraints,
            ),
            ASN1Type::Real(r) => (Kind::Real, &r.constraints),
            ASN1Type::BitString(b) => (
                Kind::BitString {
                    named: b
                        .distinguished_values
                        .iter()
                        .flatten()
                        .filter_map(|d| Some((d.name.clone(), usize::try_from(d.value).ok()?)))
                        .collect(),
                },
                &b.constraints,
            ),
            ASN1Type::OctetString(o) => (Kind::OctetString, &o.constraints),
            ASN1Type::CharacterString(c) => (
                Kind::String(match c.ty {
                    CharacterStringType::NumericString => StringKind::Numeric,
                    CharacterStringType::VisibleString => StringKind::Visible,
                    CharacterStringType::IA5String => StringKind::Ia5,
                    CharacterStringType::TeletexString => StringKind::Teletex,
                    CharacterStringType::VideotexString => StringKind::Videotex,
                    CharacterStringType::GraphicString => StringKind::Graphic,
                    CharacterStringType::GeneralString => StringKind::General,
                    CharacterStringType::UniversalString => StringKind::Universal,
                    CharacterStringType::UTF8String => StringKind::Utf8,
                    CharacterStringType::BMPString => StringKind::Bmp,
                    CharacterStringType::PrintableString => StringKind::Printable,
                }),
                &c.constraints,
            ),
            ASN1Type::Enumerated(e) => (
                Kind::Enumerated {
                    items: e
                        .members
                        .iter()
                        .map(|m| (m.name.clone(), BigInt::from(m.index)))
                        .collect(),
                    extensible: e.extensible.is_some(),
                },
                &e.constraints,
            ),
            ASN1Type::Choice(c) => {
                let mut alternatives: Vec<Alternative> = c
                    .options
                    .iter()
                    .map(|o| {
                        let mut ty = self.convert(&o.ty, &format!("{what}.{}", o.name));
                        add_constraints(&mut ty, &o.constraints);
                        if let Some(tag) = &o.tag {
                            ty.tags.insert(0, tag_spec(tag));
                        }
                        Alternative {
                            name: o.name.clone(),
                            ty,
                        }
                    })
                    .collect();
                if self.automatic && c.options.iter().all(|o| o.tag.is_none()) {
                    for (i, alternative) in alternatives.iter_mut().enumerate() {
                        alternative.ty.tags.insert(0, automatic_tag(i));
                    }
                }
                (
                    Kind::Choice {
                        alternatives,
                        extensible: c.extensible.is_some(),
                    },
                    &c.constraints,
                )
            }
            ASN1Type::Sequence(s) | ASN1Type::Set(s) => {
                if !s.components_of.is_empty() {
                    return unsupported("COMPONENTS OF");
                }
                let fields = self.fields(s, what);
                let extensible = s.extensible.is_some();
                let kind = if matches!(ty, ASN1Type::Sequence(_)) {
                    Kind::Sequence { fields, extensible }
                } else {
                    Kind::Set { fields, extensible }
                };
                (kind, &s.constraints)
            }
            ASN1Type::SequenceOf(s) | ASN1Type::SetOf(s) => {
                let mut element = self.convert(&s.element_type, &format!("{what} element"));
                if let Some(tag) = &s.element_tag {
                    element.tags.insert(0, tag_spec(tag));
                }
                let kind = if matches!(ty, ASN1Type::SequenceOf(_)) {
                    Kind::SequenceOf(Box::new(element))
                } else {
                    Kind::SetOf(Box::new(element))
                };
                (kind, &s.constraints)
            }
            ASN1Type::GeneralizedTime(t) => (Kind::GeneralizedTime, &t.constraints),
            ASN1Type::UTCTime(t) => (Kind::UtcTime, &t.constraints),
            ASN1Type::ObjectIdentifier(o) => (Kind::Oid, &o.constraints),
            ASN1Type::Any => (Kind::Any, &[]),
            ASN1Type::ElsewhereDeclaredType(d) => (
                Kind::Ref {
                    module: d.module.clone().unwrap_or_else(|| self.module.to_string()),
                    name: d.identifier.clone(),
                },
                &d.constraints,
            ),
            ASN1Type::ObjectClassField(f) => {
                // A type field (`CLASS.&Type`) is an open type; a fixed-type
                // value field has the type the class gives it.
                let field = f
                    .field_path
                    .last()
                    .map(|i| i.identifier().as_str())
                    .unwrap_or("");
                let declared = self.classes.get(&f.class).and_then(|class| {
                    class
                        .fields
                        .iter()
                        .find(|candidate| candidate.identifier.identifier() == field)
                });
                let is_type_field = field
                    .trim_start_matches('&')
                    .starts_with(|c: char| c.is_ascii_uppercase());
                match declared.map(|d| &d.ty) {
                    Some(Some(fixed)) => return self.convert(fixed, what),
                    Some(None) => (Kind::Any, &[]),
                    None if is_type_field || f.class == "TYPE-IDENTIFIER" && field == "&Type" => {
                        (Kind::Any, &[])
                    }
                    None if f.class == "TYPE-IDENTIFIER" && field == "&id" => (Kind::Oid, &[]),
                    None => return unsupported("a field of an unknown information object class"),
                }
            }
            ASN1Type::Time(_) => return unsupported("TIME"),
            ASN1Type::ChoiceSelectionType(_) => return unsupported("a selection type"),
            ASN1Type::EmbeddedPdv => return unsupported("EMBEDDED PDV"),
            ASN1Type::External => return unsupported("EXTERNAL"),
        };
        let mut converted = Type::new(kind);
        add_constraints(&mut converted, constraints);
        converted
    }

    fn fields(&self, s: &SequenceOrSet, what: &str) -> Vec<Field> {
        let mut fields: Vec<Field> = s
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let mut ty = self.convert(&m.ty, &format!("{what}.{}", m.name));
                add_constraints(&mut ty, &m.constraints);
                if let Some(tag) = &m.tag {
                    ty.tags.insert(0, tag_spec(tag));
                }
                let extension = s.extensible.is_some_and(|first| i >= first);
                let default = match &m.optionality {
                    Optionality::Default(v) => Some(Box::new(v.clone())),
                    _ => None,
                };
                Field {
                    name: m.name.clone(),
                    ty,
                    optional: extension || matches!(m.optionality, Optionality::Optional),
                    default: None,
                    has_default: default.is_some(),
                    raw_default: default,
                }
            })
            .collect();
        if self.automatic && s.members.iter().all(|m| m.tag.is_none()) {
            for (i, field) in fields.iter_mut().enumerate() {
                field.ty.tags.insert(0, automatic_tag(i));
            }
        }
        fields
    }
}

fn automatic_tag(index: usize) -> TagSpec {
    TagSpec {
        tag: Tag::context(index as u32),
        explicit: false,
    }
}

fn integer_of(value: &ASN1Value) -> Option<BigInt> {
    match value {
        ASN1Value::Integer(i) => Some(BigInt::from(*i)),
        ASN1Value::LinkedIntValue { value, .. } => Some(BigInt::from(*value)),
        ASN1Value::LinkedNestedValue { value, .. } => integer_of(value),
        _ => None,
    }
}

/// Ranges of a subtype element, or `None` if it is not a plain value set.
fn ranges_of(set: &ElementOrSetOperation) -> Option<Vec<Range>> {
    match set {
        ElementOrSetOperation::Element(element) => ranges_of_element(element),
        ElementOrSetOperation::SetOperation(op) if op.operator == SetOperator::Union => {
            let mut ranges = ranges_of_element(&op.base)?;
            ranges.extend(ranges_of(&op.operant)?);
            Some(ranges)
        }
        ElementOrSetOperation::SetOperation(_) => None,
    }
}

fn ranges_of_element(element: &SubtypeElements) -> Option<Vec<Range>> {
    match element {
        SubtypeElements::SingleValue {
            value,
            extensible: false,
        } => {
            let n = integer_of(value)?;
            Some(vec![Range {
                min: Some(n.clone()),
                max: Some(n),
            }])
        }
        SubtypeElements::ValueRange {
            min,
            max,
            extensible: false,
        } => {
            let bound = |v: &Option<ASN1Value>| match v {
                None => Some(None),
                Some(v) => integer_of(v).map(Some),
            };
            Some(vec![Range {
                min: bound(min)?,
                max: bound(max)?,
            }])
        }
        _ => None,
    }
}

fn add_constraints(ty: &mut Type, constraints: &[Constraint]) {
    for constraint in constraints {
        let Constraint::Subtype(spec) = constraint else {
            continue;
        };
        if spec.extensible {
            continue;
        }
        match &spec.set {
            ElementOrSetOperation::Element(SubtypeElements::SizeConstraint(inner)) => {
                if let Some(ranges) = ranges_of(inner) {
                    ty.constraints.size.push(ranges);
                }
            }
            set => {
                // Value ranges only make sense for INTEGER; other types use
                // the same syntax for things this crate does not check.
                if matches!(ty.kind, Kind::Integer { .. } | Kind::Ref { .. }) {
                    if let Some(ranges) = ranges_of(set) {
                        ty.constraints.value.push(ranges);
                    }
                }
            }
        }
    }
}

fn fix_defaults(
    ty: &mut Type,
    schema: &Schema,
    module: &str,
    path: &str,
    warnings: &mut Vec<String>,
) {
    match &mut ty.kind {
        Kind::Sequence { fields, .. } | Kind::Set { fields, .. } => {
            for field in fields {
                let field_path = format!("{path}.{}", field.name);
                if let Some(raw) = field.raw_default.take() {
                    field.default = default_value(&raw, &field.ty, schema, module);
                    if field.default.is_none() {
                        warnings.push(format!(
                            "{module}.{field_path}: the DEFAULT value could not be evaluated; \
                             the component is treated as OPTIONAL"
                        ));
                    }
                }
                fix_defaults(&mut field.ty, schema, module, &field_path, warnings);
            }
        }
        Kind::Choice { alternatives, .. } => {
            for alternative in alternatives {
                let alternative_path = format!("{path}.{}", alternative.name);
                fix_defaults(
                    &mut alternative.ty,
                    schema,
                    module,
                    &alternative_path,
                    warnings,
                );
            }
        }
        Kind::SequenceOf(element) | Kind::SetOf(element) => {
            fix_defaults(element, schema, module, path, warnings)
        }
        _ => {}
    }
}

fn default_value(raw: &ASN1Value, ty: &Type, schema: &Schema, module: &str) -> Option<Value> {
    let resolved = schema.resolve(ty).ok()?;
    let kind = &resolved.base.kind;
    let value = match (raw, kind) {
        (ASN1Value::LinkedNestedValue { value, .. }, _) => {
            return default_value(value, ty, schema, module)
        }
        (ASN1Value::Null, Kind::Null) => Value::Null,
        (ASN1Value::Boolean(b), Kind::Boolean) => Value::Boolean(*b),
        (ASN1Value::Integer(_) | ASN1Value::LinkedIntValue { .. }, Kind::Integer { .. }) => {
            Value::Integer(integer_of(raw)?)
        }
        (ASN1Value::Real(f), Kind::Real) => Value::Real(*f),
        (ASN1Value::Integer(i), Kind::Real) => Value::Real(*i as f64),
        (ASN1Value::String(s) | ASN1Value::LinkedCharStringValue(_, s), Kind::String(_)) => {
            Value::String(s.clone())
        }
        (ASN1Value::String(s), Kind::UtcTime | Kind::GeneralizedTime) => Value::String(s.clone()),
        (ASN1Value::Time(s), Kind::UtcTime | Kind::GeneralizedTime) => Value::String(s.clone()),
        (ASN1Value::OctetString(bytes), Kind::OctetString) => Value::OctetString(bytes.clone()),
        (ASN1Value::BitString(bits), Kind::OctetString) if bits.len() % 8 == 0 => {
            Value::OctetString(pack_bits(bits))
        }
        (ASN1Value::BitString(bits), Kind::BitString { .. }) => {
            Value::bit_string(pack_bits(bits), bits.len())
        }
        (ASN1Value::OctetString(bytes), Kind::BitString { .. }) => {
            Value::bit_string(bytes.clone(), bytes.len() * 8)
        }
        (ASN1Value::BitStringNamedBits(names), Kind::BitString { named }) => {
            named_bits(names.iter().map(String::as_str), named)?
        }
        (ASN1Value::EnumeratedValue { enumerable, .. }, Kind::Enumerated { items, .. }) => {
            items.iter().find(|(name, _)| name == enumerable)?;
            Value::Enumerated(enumerable.clone())
        }
        (ASN1Value::ObjectIdentifier(oid), Kind::Oid) => Value::Oid(
            oid.0
                .iter()
                .map(|arc| arc.number)
                .collect::<Option<Vec<u128>>>()?,
        ),
        (ASN1Value::SequenceOrSet(items), Kind::SequenceOf(_) | Kind::SetOf(_))
            if items.is_empty() =>
        {
            Value::SequenceOf(Vec::new())
        }
        (ASN1Value::LinkedArrayLikeValue(items), Kind::SequenceOf(_) | Kind::SetOf(_))
            if items.is_empty() =>
        {
            Value::SequenceOf(Vec::new())
        }
        (ASN1Value::SequenceOrSet(items), Kind::BitString { .. }) if items.is_empty() => {
            Value::bit_string(Vec::new(), 0)
        }
        (
            ASN1Value::ElsewhereDeclaredValue { identifier, .. }
            | ASN1Value::LinkedElsewhereDefinedValue { identifier, .. },
            _,
        ) => match kind {
            Kind::Integer { named } if named.iter().any(|(name, _)| name == identifier) => {
                Value::Integer(named.iter().find(|(name, _)| name == identifier)?.1.clone())
            }
            Kind::Enumerated { items, .. } if items.iter().any(|(name, _)| name == identifier) => {
                Value::Enumerated(identifier.clone())
            }
            _ => {
                let assignment = schema.find_value(module, identifier)?;
                crate::notation::parse_assignment(schema, ty, assignment, &mut Vec::new()).ok()?
            }
        },
        _ => return None,
    };
    Some(value)
}

fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    bytes
}

/// A BIT STRING value with exactly the named bits set, trailing zero bits
/// removed.
pub(crate) fn named_bits<'a>(
    names: impl Iterator<Item = &'a str>,
    named: &[(String, usize)],
) -> Option<Value> {
    let mut positions = Vec::new();
    for name in names {
        positions.push(named.iter().find(|(n, _)| n == name)?.1);
    }
    let bit_len = positions.iter().max().map_or(0, |max| max + 1);
    let mut bytes = vec![0u8; bit_len.div_ceil(8)];
    for position in positions {
        bytes[position / 8] |= 0x80 >> (position % 8);
    }
    Some(Value::BitString { bytes, bit_len })
}
