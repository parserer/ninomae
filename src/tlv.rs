//! Tag-length-value layer of BER and DER (X.690 clause 8.1).
//!
//! Header parsing is delegated to the `asn1-rs` crate; this module adds
//! offsets, the DER minimality checks and bounded handling of the
//! indefinite length form. Reading never copies: a [`Tlv`] borrows from the
//! input.

use crate::error::{err, Error, ErrorKind, Result};
use asn1_rs::{FromBer, Header, Length};

/// Maximum nesting of constructed encodings accepted when decoding.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// Tag class and number. Ordering is the canonical order of X.680 8.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tag {
    pub class: Class,
    pub number: u32,
}

impl Tag {
    pub const fn universal(number: u32) -> Tag {
        Tag {
            class: Class::Universal,
            number,
        }
    }
    pub const fn context(number: u32) -> Tag {
        Tag {
            class: Class::Context,
            number,
        }
    }

    pub const BOOLEAN: Tag = Tag::universal(1);
    pub const INTEGER: Tag = Tag::universal(2);
    pub const BIT_STRING: Tag = Tag::universal(3);
    pub const OCTET_STRING: Tag = Tag::universal(4);
    pub const NULL: Tag = Tag::universal(5);
    pub const OID: Tag = Tag::universal(6);
    pub const REAL: Tag = Tag::universal(9);
    pub const ENUMERATED: Tag = Tag::universal(10);
    pub const UTF8_STRING: Tag = Tag::universal(12);
    pub const SEQUENCE: Tag = Tag::universal(16);
    pub const SET: Tag = Tag::universal(17);
    pub const UTC_TIME: Tag = Tag::universal(23);
    pub const GENERALIZED_TIME: Tag = Tag::universal(24);

    /// Name of a universal tag, if it has one.
    pub fn universal_name(self) -> Option<&'static str> {
        if self.class != Class::Universal {
            return None;
        }
        Some(match self.number {
            0 => "EOC",
            1 => "BOOLEAN",
            2 => "INTEGER",
            3 => "BIT STRING",
            4 => "OCTET STRING",
            5 => "NULL",
            6 => "OBJECT IDENTIFIER",
            7 => "ObjectDescriptor",
            8 => "EXTERNAL",
            9 => "REAL",
            10 => "ENUMERATED",
            11 => "EMBEDDED PDV",
            12 => "UTF8String",
            13 => "RELATIVE-OID",
            14 => "TIME",
            16 => "SEQUENCE",
            17 => "SET",
            18 => "NumericString",
            19 => "PrintableString",
            20 => "TeletexString",
            21 => "VideotexString",
            22 => "IA5String",
            23 => "UTCTime",
            24 => "GeneralizedTime",
            25 => "GraphicString",
            26 => "VisibleString",
            27 => "GeneralString",
            28 => "UniversalString",
            29 => "CHARACTER STRING",
            30 => "BMPString",
            _ => return None,
        })
    }
}

impl std::fmt::Display for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.class {
            Class::Universal => match self.universal_name() {
                Some(name) => write!(f, "{name}"),
                None => write!(f, "[UNIVERSAL {}]", self.number),
            },
            Class::Application => write!(f, "[APPLICATION {}]", self.number),
            Class::Context => write!(f, "[{}]", self.number),
            Class::Private => write!(f, "[PRIVATE {}]", self.number),
        }
    }
}

/// Which encoding rules a decoder enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// Basic Encoding Rules: every form X.690 clause 8 allows.
    Ber,
    /// Distinguished Encoding Rules: the single canonical form of clause 10/11.
    Der,
}

/// One decoded tag-length-value triple, borrowing from the input.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: Tag,
    pub constructed: bool,
    /// Contents octets (without the end-of-contents marker).
    pub content: &'a [u8],
    /// The complete encoding: header, contents and any end-of-contents octets.
    pub raw: &'a [u8],
    /// Offset of the first header octet from the start of the outermost input.
    pub offset: usize,
    pub header_len: usize,
    pub indefinite: bool,
}

impl Tlv<'_> {
    pub fn content_offset(&self) -> usize {
        self.offset + self.header_len
    }
}

struct RawHeader {
    tag: Tag,
    constructed: bool,
    /// `None` for the indefinite form.
    length: Option<usize>,
    header_len: usize,
}

fn parse_header(input: &[u8]) -> Result<RawHeader> {
    if input.is_empty() {
        return err(ErrorKind::Truncated, "unexpected end of input");
    }
    let (rest, header) = Header::from_ber(input).map_err(|e| match e {
        asn1_rs::nom::Err::Incomplete(_) => {
            Error::new(ErrorKind::Truncated, "input ends inside a tag or length")
        }
        asn1_rs::nom::Err::Error(e) | asn1_rs::nom::Err::Failure(e) => match e {
            asn1_rs::Error::Incomplete(_) => {
                Error::new(ErrorKind::Truncated, "input ends inside a tag or length")
            }
            other => Error::new(ErrorKind::Malformed, format!("invalid header: {other}")),
        },
    })?;
    let class = match header.class() {
        asn1_rs::Class::Universal => Class::Universal,
        asn1_rs::Class::Application => Class::Application,
        asn1_rs::Class::ContextSpecific => Class::Context,
        asn1_rs::Class::Private => Class::Private,
    };
    let length = match header.length() {
        Length::Definite(n) => Some(n),
        Length::Indefinite => None,
    };
    Ok(RawHeader {
        tag: Tag {
            class,
            number: header.tag().0,
        },
        constructed: header.is_constructed(),
        length,
        header_len: input.len() - rest.len(),
    })
}

/// Length in octets of the complete encoding at the start of `input`.
fn encoding_len(input: &[u8], depth: usize) -> Result<usize> {
    if depth > MAX_DEPTH {
        return err(
            ErrorKind::DepthLimit,
            format!("nesting deeper than {MAX_DEPTH} levels"),
        );
    }
    let header = parse_header(input)?;
    let rest = &input[header.header_len..];
    match header.length {
        Some(n) => {
            if n > rest.len() {
                return Err(Error::new(
                    ErrorKind::Truncated,
                    format!("length {n} exceeds the {} octets available", rest.len()),
                )
                .at(0));
            }
            Ok(header.header_len + n)
        }
        None => {
            let mut pos = 0;
            loop {
                let remaining = &rest[pos..];
                if remaining.len() < 2 {
                    return Err(Error::new(
                        ErrorKind::Truncated,
                        "indefinite-length encoding is not terminated",
                    )
                    .at(header.header_len + pos));
                }
                if remaining[0] == 0 && remaining[1] == 0 {
                    return Ok(header.header_len + pos + 2);
                }
                let inner = encoding_len(remaining, depth + 1)
                    .map_err(|e| shift(e, header.header_len + pos))?;
                pos += inner;
            }
        }
    }
}

fn shift(mut e: Error, by: usize) -> Error {
    e.offset = Some(e.offset.unwrap_or(0) + by);
    e
}

/// Sequential reader over a run of TLVs.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    base: usize,
    rules: Rules,
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], rules: Rules) -> Self {
        Reader {
            data,
            pos: 0,
            base: 0,
            rules,
            depth: 0,
        }
    }

    pub fn rules(&self) -> Rules {
        self.rules
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Offset of the next unread octet from the start of the outermost input.
    pub fn offset(&self) -> usize {
        self.base + self.pos
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    /// Reader over the contents of a constructed TLV obtained from this reader.
    pub fn child(&self, tlv: &Tlv<'a>) -> Result<Reader<'a>> {
        if self.depth + 1 > MAX_DEPTH {
            return Err(Error::new(
                ErrorKind::DepthLimit,
                format!("nesting deeper than {MAX_DEPTH} levels"),
            )
            .at(tlv.offset));
        }
        Ok(Reader {
            data: tlv.content,
            pos: 0,
            base: tlv.content_offset(),
            rules: self.rules,
            depth: self.depth + 1,
        })
    }

    /// Tag of the next TLV without consuming it, or `None` at the end.
    pub fn peek_tag(&self) -> Result<Option<Tag>> {
        if self.is_empty() {
            return Ok(None);
        }
        let header = parse_header(self.remaining()).map_err(|e| e.at(self.offset()))?;
        Ok(Some(header.tag))
    }

    /// Read the next TLV.
    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let offset = self.offset();
        let input = self.remaining();
        let header = parse_header(input).map_err(|e| e.at(offset))?;
        let rest = &input[header.header_len..];
        let (content, total) = match header.length {
            Some(n) => {
                if n > rest.len() {
                    return Err(Error::new(
                        ErrorKind::Truncated,
                        format!("length {n} exceeds the {} octets available", rest.len()),
                    )
                    .at(offset));
                }
                (&rest[..n], header.header_len + n)
            }
            None => {
                if self.rules == Rules::Der {
                    return Err(Error::new(
                        ErrorKind::NotDer,
                        "indefinite length is not allowed in DER",
                    )
                    .at(offset));
                }
                let total = encoding_len(input, self.depth).map_err(|e| shift(e, offset))?;
                (&rest[..total - header.header_len - 2], total)
            }
        };
        if header.tag == Tag::universal(0) {
            return Err(
                Error::new(ErrorKind::Malformed, "unexpected end-of-contents octets").at(offset),
            );
        }
        if self.rules == Rules::Der {
            let mut canonical = Vec::with_capacity(header.header_len);
            write_header(
                &mut canonical,
                header.tag,
                header.constructed,
                content.len(),
            );
            if canonical != input[..header.header_len] {
                return Err(Error::new(
                    ErrorKind::NotDer,
                    "tag or length is not in its shortest form",
                )
                .at(offset));
            }
        }
        self.pos += total;
        Ok(Tlv {
            tag: header.tag,
            constructed: header.constructed,
            content,
            raw: &input[..total],
            offset,
            header_len: header.header_len,
            indefinite: header.length.is_none(),
        })
    }

    /// Fail with [`ErrorKind::TrailingData`] unless everything was consumed.
    pub fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::TrailingData,
                format!("{} unexpected trailing octets", self.data.len() - self.pos),
            )
            .at(self.offset()))
        }
    }
}

/// Append an identifier and definite length in their shortest (DER) form.
pub fn write_header(out: &mut Vec<u8>, tag: Tag, constructed: bool, length: usize) {
    let class_bits = match tag.class {
        Class::Universal => 0x00,
        Class::Application => 0x40,
        Class::Context => 0x80,
        Class::Private => 0xC0,
    };
    let first = class_bits | if constructed { 0x20 } else { 0 };
    if tag.number < 31 {
        out.push(first | tag.number as u8);
    } else {
        out.push(first | 0x1F);
        write_base128(out, u128::from(tag.number));
    }
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = (length as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Append a complete definite-length TLV.
pub fn write_tlv(out: &mut Vec<u8>, tag: Tag, constructed: bool, content: &[u8]) {
    write_header(out, tag, constructed, content.len());
    out.extend_from_slice(content);
}

/// Append `value` as base-128 with continuation bits, most significant group first.
pub(crate) fn write_base128(out: &mut Vec<u8>, value: u128) {
    let mut groups = [0u8; 19];
    let mut n = 0;
    let mut v = value;
    loop {
        groups[n] = (v & 0x7F) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(groups[i] | if i == 0 { 0 } else { 0x80 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_long_lengths() {
        let mut out = Vec::new();
        write_tlv(&mut out, Tag::OCTET_STRING, false, &[0xAA; 3]);
        assert_eq!(out, [0x04, 0x03, 0xAA, 0xAA, 0xAA]);
        let mut out = Vec::new();
        write_header(&mut out, Tag::SEQUENCE, true, 435);
        assert_eq!(out, [0x30, 0x82, 0x01, 0xB3]);
        let mut out = Vec::new();
        write_header(&mut out, Tag::SEQUENCE, true, 128);
        assert_eq!(out, [0x30, 0x81, 0x80]);
    }

    #[test]
    fn high_tag_numbers_round_trip() {
        for number in [0, 30, 31, 127, 128, 16383, 16384, u32::MAX] {
            let tag = Tag {
                class: Class::Private,
                number,
            };
            let mut out = Vec::new();
            write_tlv(&mut out, tag, false, &[1]);
            let mut reader = Reader::new(&out, Rules::Der);
            let tlv = reader.read().unwrap();
            assert_eq!(tlv.tag, tag);
            assert_eq!(tlv.content, [1]);
            reader.finish().unwrap();
        }
    }

    #[test]
    fn der_rejects_non_minimal_length() {
        let bytes = [0x04, 0x81, 0x01, 0xAA];
        assert_eq!(
            Reader::new(&bytes, Rules::Der).read().unwrap_err().kind,
            ErrorKind::NotDer
        );
        assert_eq!(
            Reader::new(&bytes, Rules::Ber).read().unwrap().content,
            [0xAA]
        );
    }

    #[test]
    fn indefinite_length() {
        let bytes = [
            0x30, 0x80, 0x02, 0x01, 0x05, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00, 0xFF,
        ];
        let mut reader = Reader::new(&bytes, Rules::Ber);
        let tlv = reader.read().unwrap();
        assert!(tlv.indefinite);
        assert_eq!(tlv.content, &bytes[2..9]);
        assert_eq!(tlv.raw.len(), 11);
        assert_eq!(reader.finish().unwrap_err().kind, ErrorKind::TrailingData);
        assert_eq!(
            Reader::new(&bytes, Rules::Der).read().unwrap_err().kind,
            ErrorKind::NotDer
        );
    }

    #[test]
    fn truncation_and_depth() {
        assert_eq!(
            Reader::new(&[0x30, 0x05, 0x00], Rules::Ber)
                .read()
                .unwrap_err()
                .kind,
            ErrorKind::Truncated
        );
        assert_eq!(
            Reader::new(&[0x30, 0x80, 0x02], Rules::Ber)
                .read()
                .unwrap_err()
                .kind,
            ErrorKind::Truncated
        );
        let mut deep = Vec::new();
        for _ in 0..(MAX_DEPTH + 5) {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        assert_eq!(
            Reader::new(&deep, Rules::Ber).read().unwrap_err().kind,
            ErrorKind::DepthLimit
        );
    }
}
