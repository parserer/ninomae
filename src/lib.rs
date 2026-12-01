//! Schema-driven ASN.1: load modules written in ASN.1 notation, then encode
//! values to DER and decode them from BER or DER, at run time and without
//! generating code.
//!
//! ```
//! use ninomae::{Rules, Schema, Value};
//!
//! let schema = Schema::parse(
//!     "Demo DEFINITIONS ::= BEGIN
//!      Point ::= SEQUENCE { x INTEGER, y INTEGER }
//!      END",
//! )?;
//! let point = schema.find_type("Point")?;
//!
//! let value = ninomae::notation::parse_value(&schema, &point, "Demo", "{ x 1, y -1 }")?;
//! let der = schema.encode(&point, &value)?;
//! assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xFF]);
//!
//! let decoded = schema.decode(&point, &der, Rules::Der)?;
//! assert_eq!(decoded.field("y"), Some(&Value::integer(-1)));
//! assert_eq!(
//!     ninomae::notation::to_notation(&schema, &point, &decoded)?,
//!     "{ x 1, y -1 }"
//! );
//! # Ok::<(), ninomae::Error>(())
//! ```
//!
//! The pieces, from the bottom up:
//!
//! - [`tlv`]: tags, lengths and a zero-copy reader for BER and DER.
//! - [`prim`]: contents of the primitive types (INTEGER, REAL, strings, ...).
//! - [`schema`]: the linked model of ASN.1 modules; [`Schema`] is the entry
//!   point and carries [`Schema::encode`] and [`Schema::decode`].
//! - [`value`]: [`Value`], the dynamically typed value those work on.
//! - [`notation`] and [`jer`]: values as ASN.1 value notation and as JSON.
//! - [`view`]: a dump of any encoding that needs no schema.
//!
//! Decoding is safe on untrusted input: it does not panic and bounds its
//! recursion. Schemas, on the other hand, are trusted input. The README lists
//! what is and is not supported.

#![forbid(unsafe_code)]

pub mod codec;
pub mod error;
pub mod jer;
pub mod lexer;
pub mod notation;
pub mod pem;
pub mod prim;
pub mod schema;
pub mod source;
pub mod tlv;
pub mod value;
pub mod view;

pub use error::{Error, ErrorKind, Result};
pub use schema::{Schema, Type};
pub use tlv::Rules;
pub use value::Value;
