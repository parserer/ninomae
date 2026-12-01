//! Schema-less dump of a BER encoding, in the spirit of `openssl asn1parse`.

use crate::error::Result;
use crate::notation::hex;
use crate::prim::{self, StringKind};
use crate::tlv::{Class, Reader, Rules, Tlv};
use std::fmt::Write;

/// Longest value preview, in octets, before it is cut with an ellipsis.
const PREVIEW_OCTETS: usize = 32;

/// Render every TLV in `bytes` as an indented tree, one line per TLV:
/// offset, tag, length and, for primitive encodings, the value.
///
/// An OCTET STRING or BIT STRING whose contents are themselves a complete
/// SEQUENCE or SET encoding is expanded and marked `encapsulates`.
pub fn dump(bytes: &[u8]) -> Result<String> {
    dump_with(bytes, true)
}

/// Like [`dump`]; with `expand` false, encapsulated encodings are shown as
/// plain OCTET STRING or BIT STRING values.
pub fn dump_with(bytes: &[u8], expand: bool) -> Result<String> {
    let mut out = String::new();
    let mut reader = Reader::new(bytes, Rules::Ber);
    walk(&mut reader, 0, 0, expand, &mut out)?;
    Ok(out)
}

fn walk(
    reader: &mut Reader<'_>,
    indent: usize,
    shift: usize,
    expand: bool,
    out: &mut String,
) -> Result<()> {
    while !reader.is_empty() {
        let tlv = reader.read()?;
        let length = if tlv.indefinite {
            format!("{} bytes, indefinite length", tlv.content.len())
        } else {
            format!("{} bytes", tlv.content.len())
        };
        let _ = write!(
            out,
            "{:5}: {}{} ({length})",
            tlv.offset + shift,
            "  ".repeat(indent),
            tlv.tag
        );
        if tlv.constructed {
            out.push('\n');
            let mut child = reader.child(&tlv)?;
            walk(&mut child, indent + 1, shift, expand, out)?;
            continue;
        }
        let encapsulated = if expand { encapsulated(&tlv) } else { None };
        match &encapsulated {
            Some(_) => out.push_str(" encapsulates\n"),
            None => {
                let preview = preview(&tlv);
                if !preview.is_empty() {
                    let _ = write!(out, " {preview}");
                }
                out.push('\n');
            }
        }
        if let Some((inner, inner_offset)) = encapsulated {
            let mut nested = Reader::new(inner, Rules::Ber);
            walk(&mut nested, indent + 1, shift + inner_offset, expand, out)?;
        }
    }
    Ok(())
}

/// Contents of a primitive OCTET STRING or BIT STRING that are a complete
/// SEQUENCE or SET, with their absolute offset.
fn encapsulated<'a>(tlv: &Tlv<'a>) -> Option<(&'a [u8], usize)> {
    if tlv.tag.class != Class::Universal {
        return None;
    }
    let (inner, skip) = match tlv.tag.number {
        4 => (tlv.content, 0),
        3 if tlv.content.first() == Some(&0) => (&tlv.content[1..], 1),
        _ => return None,
    };
    if !matches!(inner.first(), Some(0x30 | 0x31)) {
        return None;
    }
    fn well_formed(reader: &mut Reader<'_>) -> bool {
        while !reader.is_empty() {
            let Ok(tlv) = reader.read() else {
                return false;
            };
            if tlv.constructed {
                let Ok(mut child) = reader.child(&tlv) else {
                    return false;
                };
                if !well_formed(&mut child) {
                    return false;
                }
            }
        }
        true
    }
    well_formed(&mut Reader::new(inner, Rules::Ber)).then_some((inner, tlv.content_offset() + skip))
}

fn preview(tlv: &Tlv<'_>) -> String {
    let content = tlv.content;
    let hex_preview = |bytes: &[u8]| {
        if bytes.len() > PREVIEW_OCTETS {
            format!("{}...", hex(&bytes[..PREVIEW_OCTETS]))
        } else {
            hex(bytes)
        }
    };
    if tlv.tag.class != Class::Universal {
        return hex_preview(content);
    }
    let string = |kind: StringKind| match prim::decode_string(kind, content) {
        Ok(text) => format!("{text:?}"),
        Err(_) => hex_preview(content),
    };
    match tlv.tag.number {
        1 => match prim::decode_boolean(content) {
            Ok(true) => "TRUE".into(),
            Ok(false) => "FALSE".into(),
            Err(_) => hex_preview(content),
        },
        2 | 10 => match prim::decode_integer(content) {
            Ok(n) if content.len() <= 16 => n.to_string(),
            _ => format!("0x{}", hex_preview(content)),
        },
        3 => match content.split_first() {
            Some((unused, data)) => format!("{} (unused bits: {unused})", hex_preview(data)),
            None => String::new(),
        },
        5 => String::new(),
        6 => match prim::decode_oid(content) {
            Ok(arcs) => arcs
                .iter()
                .map(u128::to_string)
                .collect::<Vec<_>>()
                .join("."),
            Err(_) => hex_preview(content),
        },
        9 => match prim::decode_real(content, Rules::Ber) {
            Ok(f) => format!("{f:?}"),
            Err(_) => hex_preview(content),
        },
        12 => string(StringKind::Utf8),
        18 => string(StringKind::Numeric),
        19 => string(StringKind::Printable),
        20 => string(StringKind::Teletex),
        22 => string(StringKind::Ia5),
        23 | 24 | 26 => string(StringKind::Visible),
        28 => string(StringKind::Universal),
        30 => string(StringKind::Bmp),
        _ => hex_preview(content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dumps_nested_and_encapsulated_values() {
        // SEQUENCE { INTEGER 5, [0] { UTF8String "hi" }, OCTET STRING { SEQUENCE { NULL } } }
        let bytes = [
            0x30, 0x0F, 0x02, 0x01, 0x05, 0xA0, 0x04, 0x0C, 0x02, b'h', b'i', 0x04, 0x04, 0x30,
            0x02, 0x05, 0x00,
        ];
        assert_eq!(
            dump(&bytes).unwrap(),
            "    0: SEQUENCE (15 bytes)\n    2:   INTEGER (1 bytes) 5\n    5:   [0] (4 bytes)\n    7:     UTF8String (2 bytes) \"hi\"\n   11:   OCTET STRING (4 bytes) encapsulates\n   13:     SEQUENCE (2 bytes)\n   15:       NULL (0 bytes)\n"
        );
        assert!(dump(&[0x30, 0x05, 0x02]).is_err());
    }
}
