//! Resolved ASN.1 schema: the types and values of one or more modules.
//!
//! Module syntax is parsed by the `rasn-compiler` crate; [`Schema::load`]
//! converts its output into the small, fully linked model defined here, which
//! is what the codec and the value notation work from.

use crate::error::{err, Error, ErrorKind, Result};
use crate::prim::StringKind;
use crate::source::{self, ValueAssignment, HIDDEN_PREFIX};
use crate::tlv::{Class, Tag};
use crate::value::Value;
use num_bigint::BigInt;
use std::collections::BTreeMap;

mod load;
pub(crate) use load::named_bits;

/// A tag written in the schema, e.g. `[APPLICATION 3] IMPLICIT`.
#[derive(Debug, Clone, PartialEq)]
pub struct TagSpec {
    pub tag: Tag,
    pub explicit: bool,
}

/// Inclusive bounds; `None` is `MIN` or `MAX`.
#[derive(Debug, Clone, PartialEq)]
pub struct Range {
    pub min: Option<BigInt>,
    pub max: Option<BigInt>,
}

impl Range {
    pub fn contains(&self, n: &BigInt) -> bool {
        self.min.as_ref().is_none_or(|min| n >= min) && self.max.as_ref().is_none_or(|max| n <= max)
    }
}

/// The subtype constraints the codec enforces.
///
/// Each entry is one constraint (a union of ranges); all entries must hold.
/// Extensible constraints and kinds other than value and size are not
/// recorded and therefore not enforced.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Constraints {
    pub value: Vec<Vec<Range>>,
    pub size: Vec<Vec<Range>>,
}

impl Constraints {
    pub fn is_empty(&self) -> bool {
        self.value.is_empty() && self.size.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Type {
    /// Tags applied to this type, outermost first.
    pub tags: Vec<TagSpec>,
    pub kind: Kind,
    pub constraints: Constraints,
}

impl Type {
    pub fn new(kind: Kind) -> Type {
        Type {
            tags: Vec::new(),
            kind,
            constraints: Constraints::default(),
        }
    }

    /// A reference to the named type of the named module.
    pub fn reference(module: &str, name: &str) -> Type {
        Type::new(Kind::Ref {
            module: module.to_string(),
            name: name.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Null,
    Boolean,
    Integer {
        named: Vec<(String, BigInt)>,
    },
    Enumerated {
        items: Vec<(String, BigInt)>,
        extensible: bool,
    },
    Real,
    BitString {
        named: Vec<(String, usize)>,
    },
    OctetString,
    Oid,
    String(StringKind),
    UtcTime,
    GeneralizedTime,
    Sequence {
        fields: Vec<Field>,
        extensible: bool,
    },
    Set {
        fields: Vec<Field>,
        extensible: bool,
    },
    SequenceOf(Box<Type>),
    SetOf(Box<Type>),
    Choice {
        alternatives: Vec<Alternative>,
        extensible: bool,
    },
    /// `ANY` or an open type: any single encoding.
    Any,
    Ref {
        module: String,
        name: String,
    },
    /// Parsed, but not usable for encoding or decoding; the text says why.
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    /// `OPTIONAL`, or an extension addition (which may always be absent).
    pub optional: bool,
    /// The `DEFAULT` value, when it could be evaluated.
    pub default: Option<Value>,
    /// True if the component has a `DEFAULT`, even one that could not be
    /// evaluated.
    pub has_default: bool,
    pub(crate) raw_default: Option<Box<rasn_compiler::prelude::ir::ASN1Value>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alternative {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Module {
    pub name: String,
    pub types: BTreeMap<String, Type>,
    /// Imported symbol to the module it comes from.
    pub imports: BTreeMap<String, String>,
}

/// A type with its references followed and its tagging worked out.
#[derive(Debug, Clone)]
pub struct Resolved<'a> {
    /// Tags of the encoding, outermost first. When `has_own_tag` is set the
    /// last one belongs to the base encoding and the others are explicit
    /// wrappers; otherwise all of them are explicit wrappers.
    pub layers: Vec<Tag>,
    pub has_own_tag: bool,
    /// The underlying type; never a [`Kind::Ref`].
    pub base: &'a Type,
    /// Constraints collected along the reference chain.
    pub constraints: Vec<&'a Constraints>,
    /// Module the base type is defined in.
    pub module: &'a str,
}

#[derive(Debug, Clone, Default)]
pub struct Schema {
    pub modules: BTreeMap<String, Module>,
    values: Vec<ValueAssignment>,
    /// Non-fatal findings from parsing and linking.
    pub warnings: Vec<String>,
}

/// One schema source: an optional file name for diagnostics, and its text.
pub struct Source<'a> {
    pub name: Option<&'a str>,
    pub text: &'a str,
}

impl Schema {
    /// Parse a single source text holding one or more modules.
    pub fn parse(text: &str) -> Result<Schema> {
        Schema::load(&[Source { name: None, text }])
    }

    /// Parse and link several sources as one schema.
    pub fn load(sources: &[Source<'_>]) -> Result<Schema> {
        load::load(sources)
    }

    /// Read and link the given `.asn1` files.
    pub fn load_files<P: AsRef<std::path::Path>>(paths: &[P]) -> Result<Schema> {
        let mut texts = Vec::new();
        for path in paths {
            let path = path.as_ref();
            let text = std::fs::read_to_string(path).map_err(|e| {
                Error::new(
                    ErrorKind::Io,
                    format!("cannot read {}: {e}", path.display()),
                )
            })?;
            texts.push((path.display().to_string(), text));
        }
        let sources: Vec<Source<'_>> = texts
            .iter()
            .map(|(name, text)| Source {
                name: Some(name),
                text,
            })
            .collect();
        Schema::load(&sources)
    }

    /// Names of all user-defined types as `(module, type)`.
    pub fn type_names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.modules.values().flat_map(|m| {
            m.types
                .keys()
                .filter(|name| !name.starts_with(HIDDEN_PREFIX))
                .map(move |name| (m.name.as_str(), name.as_str()))
        })
    }

    /// Find a type by `Name` or `Module.Name`.
    pub fn find_type(&self, name: &str) -> Result<Type> {
        if let Some((module, ty)) = name.split_once('.') {
            return match self.modules.get(module) {
                Some(m) if m.types.contains_key(ty) => Ok(Type::reference(module, ty)),
                Some(_) => err(
                    ErrorKind::Schema,
                    format!("module {module} has no type {ty}"),
                ),
                None => err(ErrorKind::Schema, format!("no module named {module}")),
            };
        }
        let found: Vec<&str> = self
            .type_names()
            .filter(|(_, ty)| *ty == name)
            .map(|(module, _)| module)
            .collect();
        match found[..] {
            [module] => Ok(Type::reference(module, name)),
            [] => err(ErrorKind::Schema, format!("no type named {name}")),
            _ => err(
                ErrorKind::Schema,
                format!(
                    "type {name} is defined in several modules ({}); write Module.{name}",
                    found.join(", ")
                ),
            ),
        }
    }

    pub(crate) fn lookup(&self, module: &str, name: &str) -> Result<(&Type, &str)> {
        let mut module_name = module;
        // Follow import chains (a module may re-export by importing).
        for _ in 0..16 {
            let Some(m) = self.modules.get(module_name) else {
                return err(ErrorKind::Schema, format!("no module named {module_name}"));
            };
            if let Some(ty) = m.types.get(name) {
                return Ok((ty, m.name.as_str()));
            }
            match m.imports.get(name) {
                Some(from) => module_name = from,
                None => break,
            }
        }
        err(
            ErrorKind::Schema,
            format!("type {name} is not defined (referenced from module {module})"),
        )
    }

    /// Follow references from `ty` to its base type and compute its tags.
    ///
    /// `module` is the module `ty` appears in; pass any module name for a
    /// type obtained from [`Schema::find_type`].
    pub fn resolve<'a>(&'a self, ty: &'a Type) -> Result<Resolved<'a>> {
        let mut specs: Vec<&TagSpec> = Vec::new();
        let mut constraints = Vec::new();
        let mut current = ty;
        let mut module: &str = "";
        for _ in 0..64 {
            specs.extend(current.tags.iter());
            if !current.constraints.is_empty() {
                constraints.push(&current.constraints);
            }
            match &current.kind {
                Kind::Ref { module: m, name } => {
                    let (target, defined_in) = self.lookup(m, name)?;
                    current = target;
                    module = defined_in;
                }
                Kind::Unsupported(why) => return err(ErrorKind::Unsupported, why.clone()),
                kind => {
                    let own = universal_tag(kind);
                    let mut layers: Vec<Tag> = own.into_iter().collect();
                    for spec in specs.iter().rev() {
                        // An implicit tag replaces the outermost tag; a type
                        // without a tag of its own (CHOICE, open type) is
                        // always tagged explicitly (X.680 31.2.7).
                        if spec.explicit || layers.is_empty() {
                            layers.insert(0, spec.tag);
                        } else {
                            layers[0] = spec.tag;
                        }
                    }
                    return Ok(Resolved {
                        layers,
                        has_own_tag: own.is_some(),
                        base: current,
                        constraints,
                        module,
                    });
                }
            }
        }
        err(ErrorKind::Schema, "type references form a cycle")
    }

    /// The tags an encoding of `ty` can start with; `None` means any tag.
    pub fn leading_tags(&self, ty: &Type) -> Result<Option<Vec<Tag>>> {
        let mut tags = Vec::new();
        Ok(self.collect_leading_tags(ty, &mut tags, 0)?.then_some(tags))
    }

    /// Returns false if any tag is possible.
    fn collect_leading_tags(&self, ty: &Type, out: &mut Vec<Tag>, depth: usize) -> Result<bool> {
        if depth > 32 {
            return err(ErrorKind::Schema, "CHOICE types nest without bound");
        }
        let resolved = self.resolve(ty)?;
        if let Some(first) = resolved.layers.first() {
            out.push(*first);
            return Ok(true);
        }
        match &resolved.base.kind {
            Kind::Choice { alternatives, .. } => {
                for alternative in alternatives {
                    if !self.collect_leading_tags(&alternative.ty, out, depth + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Types that cannot be encoded or decoded, as `(module, type, reason)`:
    /// those that refer to undefined types or use unsupported constructs,
    /// directly or in a component.
    pub fn unusable_types(&self) -> Vec<(String, String, String)> {
        fn walk(schema: &Schema, ty: &Type, path: &str) -> Option<String> {
            let resolved = match schema.resolve(ty) {
                Ok(resolved) => resolved,
                Err(e) if path.is_empty() => return Some(e.message),
                Err(e) => return Some(format!("{path}: {}", e.message)),
            };
            // A reference is checked where it is defined, not at each use.
            if matches!(ty.kind, Kind::Ref { .. }) {
                return None;
            }
            let join = |name: &str| {
                if path.is_empty() {
                    name.to_string()
                } else {
                    format!("{path}.{name}")
                }
            };
            if let Some(clash) = schema.tag_clash(&resolved.base.kind) {
                return Some(if path.is_empty() {
                    clash
                } else {
                    format!("{path}: {clash}")
                });
            }
            match &resolved.base.kind {
                Kind::Sequence { fields, .. } | Kind::Set { fields, .. } => fields
                    .iter()
                    .find_map(|f| walk(schema, &f.ty, &join(&f.name))),
                Kind::Choice { alternatives, .. } => alternatives
                    .iter()
                    .find_map(|a| walk(schema, &a.ty, &join(&a.name))),
                Kind::SequenceOf(element) | Kind::SetOf(element) => {
                    walk(schema, element, &join("element"))
                }
                _ => None,
            }
        }
        let mut found = Vec::new();
        for (module, name) in self.type_names() {
            let Some(ty) = self.modules.get(module).and_then(|m| m.types.get(name)) else {
                continue;
            };
            if let Some(reason) = walk(self, ty, "") {
                found.push((module.to_string(), name.to_string(), reason));
            }
        }
        found
    }

    /// Describe two components that a decoder could not tell apart because
    /// their tags are not distinct (X.680 25.6, 27.3 and 29.3), if any.
    fn tag_clash(&self, kind: &Kind) -> Option<String> {
        // Tags of each component; unresolvable ones are reported elsewhere.
        let tags_of = |ty: &Type| self.leading_tags(ty).ok();
        let clash = |a: &str, a_tags: &Option<Vec<Tag>>, b: &str, b_tags: &Option<Vec<Tag>>| {
            let common = match (a_tags, b_tags) {
                (Some(x), Some(y)) => x.iter().find(|t| y.contains(t)).map(Tag::to_string),
                // An open type can start with any tag at all.
                _ => Some("any tag".to_string()),
            }?;
            Some(format!(
                "components {a} and {b} cannot be told apart: both can start with {common}"
            ))
        };
        match kind {
            Kind::Choice { alternatives, .. } => {
                let tags: Vec<_> = alternatives
                    .iter()
                    .map(|a| tags_of(&a.ty))
                    .collect::<Option<_>>()?;
                for (i, a) in alternatives.iter().enumerate() {
                    for (j, b) in alternatives.iter().enumerate().skip(i + 1) {
                        if let Some(found) = clash(&a.name, &tags[i], &b.name, &tags[j]) {
                            return Some(found);
                        }
                    }
                }
                None
            }
            Kind::Set { fields, .. } => {
                let tags: Vec<_> = fields
                    .iter()
                    .map(|f| tags_of(&f.ty))
                    .collect::<Option<_>>()?;
                for (i, a) in fields.iter().enumerate() {
                    for (j, b) in fields.iter().enumerate().skip(i + 1) {
                        if let Some(found) = clash(&a.name, &tags[i], &b.name, &tags[j]) {
                            return Some(found);
                        }
                    }
                }
                None
            }
            Kind::Sequence { fields, .. } => {
                // A component that may be absent must differ from every
                // component up to and including the next mandatory one.
                let tags: Vec<_> = fields
                    .iter()
                    .map(|f| tags_of(&f.ty))
                    .collect::<Option<_>>()?;
                for (i, a) in fields.iter().enumerate() {
                    if !(a.optional || a.has_default) {
                        continue;
                    }
                    for (j, b) in fields.iter().enumerate().skip(i + 1) {
                        if let Some(found) = clash(&a.name, &tags[i], &b.name, &tags[j]) {
                            return Some(found);
                        }
                        if !(b.optional || b.has_default) {
                            break;
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// The value assignments of the schema, in source order.
    pub fn values(&self) -> &[ValueAssignment] {
        &self.values
    }

    /// The governing type of a value assignment.
    pub fn value_type(&self, assignment: &ValueAssignment) -> Result<Type> {
        if let Some(hidden) = &assignment.hidden_type {
            return Ok(Type::reference(&assignment.module, hidden));
        }
        let words: Vec<&str> = assignment.type_text.split_whitespace().collect();
        match words[..] {
            ["INTEGER"] => Ok(Type::new(Kind::Integer { named: Vec::new() })),
            ["BOOLEAN"] => Ok(Type::new(Kind::Boolean)),
            ["OBJECT", "IDENTIFIER"] => Ok(Type::new(Kind::Oid)),
            _ => err(
                ErrorKind::Schema,
                format!("cannot determine the type of value {}", assignment.name),
            ),
        }
    }

    /// Find a value assignment visible from `module` (defined there or imported).
    pub fn find_value(&self, module: &str, name: &str) -> Option<&ValueAssignment> {
        let mut module_name = module;
        for _ in 0..16 {
            if let Some(v) = self
                .values
                .iter()
                .find(|v| v.module == module_name && v.name == name)
            {
                return Some(v);
            }
            module_name = self.modules.get(module_name)?.imports.get(name)?;
        }
        None
    }

    /// Evaluate a value assignment to its type and value.
    pub fn evaluate(&self, assignment: &ValueAssignment) -> Result<(Type, Value)> {
        let ty = self.value_type(assignment)?;
        let value = crate::notation::parse_assignment(self, &ty, assignment, &mut Vec::new())?;
        Ok((ty, value))
    }
}

/// The universal tag of a base type; `None` for CHOICE and open types.
pub fn universal_tag(kind: &Kind) -> Option<Tag> {
    let number = match kind {
        Kind::Boolean => 1,
        Kind::Integer { .. } => 2,
        Kind::BitString { .. } => 3,
        Kind::OctetString => 4,
        Kind::Null => 5,
        Kind::Oid => 6,
        Kind::Real => 9,
        Kind::Enumerated { .. } => 10,
        Kind::String(kind) => kind.universal_tag_number(),
        Kind::Sequence { .. } | Kind::SequenceOf(_) => 16,
        Kind::Set { .. } | Kind::SetOf(_) => 17,
        Kind::UtcTime => 23,
        Kind::GeneralizedTime => 24,
        Kind::Choice { .. } | Kind::Any | Kind::Ref { .. } | Kind::Unsupported(_) => return None,
    };
    Some(Tag {
        class: Class::Universal,
        number,
    })
}
