//! Error type shared by every layer of the crate.

use std::fmt;

/// Broad classification of a failure, stable enough to match on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Input ended before the encoding was complete.
    Truncated,
    /// The bytes are not a well-formed BER encoding.
    Malformed,
    /// The bytes are valid BER but violate a DER restriction.
    NotDer,
    /// A tag other than the one the schema requires was found.
    UnexpectedTag,
    /// The contents are not a valid value of the expected type.
    InvalidValue,
    /// A subtype constraint (value range, size) is violated.
    Constraint,
    /// Bytes remain after the outermost value.
    TrailingData,
    /// Nesting is deeper than [`crate::tlv::MAX_DEPTH`].
    DepthLimit,
    /// The ASN.1 schema could not be parsed or is inconsistent.
    Schema,
    /// ASN.1 value notation could not be parsed.
    Notation,
    /// A value does not fit the type it is being encoded as.
    TypeMismatch,
    /// The construct is valid ASN.1 but not supported by this crate.
    Unsupported,
    /// Reading or writing a file failed.
    Io,
}

/// An error with as much location information as the failing layer had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
    /// Byte offset into the encoded input, for decoding errors.
    pub offset: Option<usize>,
    /// Path of component names from the outermost type inwards.
    pub path: Vec<String>,
    /// Line and column (1-based) in a source text, for notation and schema errors.
    pub position: Option<(usize, usize)>,
    /// File the error refers to, when known.
    pub file: Option<String>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
            offset: None,
            path: Vec::new(),
            position: None,
            file: None,
        }
    }

    pub fn at(mut self, offset: usize) -> Self {
        if self.offset.is_none() {
            self.offset = Some(offset);
        }
        self
    }

    pub fn at_position(mut self, line: usize, column: usize) -> Self {
        if self.position.is_none() {
            self.position = Some((line, column));
        }
        self
    }

    pub fn in_file(mut self, file: impl Into<String>) -> Self {
        if self.file.is_none() {
            self.file = Some(file.into());
        }
        self
    }

    /// Record that the error happened inside the named component.
    pub fn within(mut self, component: &str) -> Self {
        self.path.insert(0, component.to_string());
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{file}:")?;
            if let Some((line, column)) = self.position {
                write!(f, "{line}:{column}:")?;
            }
            write!(f, " ")?;
        } else if let Some((line, column)) = self.position {
            write!(f, "line {line}, column {column}: ")?;
        }
        write!(f, "{}", self.message)?;
        if let Some(offset) = self.offset {
            write!(f, " (at byte {offset}")?;
            if !self.path.is_empty() {
                write!(f, ", in {}", self.path.join("."))?;
            }
            write!(f, ")")?;
        } else if !self.path.is_empty() {
            write!(f, " (in {})", self.path.join("."))?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::new(ErrorKind::Io, e.to_string())
    }
}

/// Shorthand used throughout the crate.
pub(crate) fn err<T>(kind: ErrorKind, message: impl Into<String>) -> Result<T> {
    Err(Error::new(kind, message))
}
