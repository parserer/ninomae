//! Contents-octet codecs for the primitive universal types (X.690 clause 8).
//!
//! Every `decode_*` function accepts all BER forms. Canonical-form (DER)
//! checks are done by the caller, which re-encodes the decoded value and
//! compares the octets; only the checks that cannot be expressed that way
//! live here.

use crate::error::{err, ErrorKind, Result};
use crate::tlv::{write_base128, Rules};
use num_bigint::BigInt;

pub fn decode_boolean(content: &[u8]) -> Result<bool> {
    match content {
        [b] => Ok(*b != 0),
        _ => err(ErrorKind::Malformed, "BOOLEAN must be exactly one octet"),
    }
}

pub fn encode_boolean(value: bool) -> Vec<u8> {
    vec![if value { 0xFF } else { 0x00 }]
}

pub fn decode_integer(content: &[u8]) -> Result<BigInt> {
    if content.is_empty() {
        return err(ErrorKind::Malformed, "INTEGER has no contents octets");
    }
    Ok(BigInt::from_signed_bytes_be(content))
}

/// Two's complement in the fewest octets (X.690 8.3.2).
pub fn encode_integer(value: &BigInt) -> Vec<u8> {
    value.to_signed_bytes_be()
}

pub fn decode_oid(content: &[u8]) -> Result<Vec<u128>> {
    if content.is_empty() {
        return err(
            ErrorKind::Malformed,
            "OBJECT IDENTIFIER has no contents octets",
        );
    }
    let mut subidentifiers: Vec<u128> = Vec::new();
    let mut current: u128 = 0;
    let mut in_progress = false;
    for &b in content {
        if !in_progress && b == 0x80 {
            return err(
                ErrorKind::Malformed,
                "OBJECT IDENTIFIER subidentifier has a leading 0x80 octet",
            );
        }
        if current >> (128 - 7) != 0 {
            return err(
                ErrorKind::Unsupported,
                "OBJECT IDENTIFIER arc does not fit in 128 bits",
            );
        }
        current = (current << 7) | u128::from(b & 0x7F);
        in_progress = b & 0x80 != 0;
        if !in_progress {
            subidentifiers.push(current);
            current = 0;
        }
    }
    if in_progress {
        return err(
            ErrorKind::Malformed,
            "OBJECT IDENTIFIER ends inside a subidentifier",
        );
    }
    let first = subidentifiers[0];
    let (a, b) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _ => (2, first - 80),
    };
    let mut arcs = vec![a, b];
    arcs.extend_from_slice(&subidentifiers[1..]);
    Ok(arcs)
}

pub fn encode_oid(arcs: &[u128]) -> Result<Vec<u8>> {
    if arcs.len() < 2 {
        return err(
            ErrorKind::InvalidValue,
            "OBJECT IDENTIFIER needs at least two arcs",
        );
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return err(
            ErrorKind::InvalidValue,
            format!(
                "OBJECT IDENTIFIER cannot start with {}.{}: the first arc is 0 to 2 and, below 2, the second is 0 to 39",
                arcs[0], arcs[1]
            ),
        );
    }
    let first = (arcs[0] * 40).checked_add(arcs[1]).ok_or_else(|| {
        crate::Error::new(
            ErrorKind::Unsupported,
            "OBJECT IDENTIFIER arc does not fit in 128 bits",
        )
    })?;
    let mut out = Vec::new();
    write_base128(&mut out, first);
    for arc in &arcs[2..] {
        write_base128(&mut out, *arc);
    }
    Ok(out)
}

/// `2^exponent` as an exactly represented `f64`: zero below the subnormal
/// range and infinity above the normal one.
///
/// Built from the bit pattern because the precision of `f64::powi` is not
/// guaranteed, and DER needs these to be exact.
fn power_of_two(exponent: i32) -> f64 {
    match exponent {
        ..=-1075 => 0.0,
        -1074..=-1023 => f64::from_bits(1u64 << (exponent + 1074)),
        -1022..=1023 => f64::from_bits(((exponent + 1023) as u64) << 52),
        _ => f64::INFINITY,
    }
}

/// `value * 2^exponent`, exact whenever the result is representable.
pub(crate) fn scale_by_power_of_two(value: f64, exponent: i32) -> f64 {
    // In two steps, so that neither factor leaves the range of an f64 when
    // the product does not.
    let half = exponent / 2;
    value * power_of_two(half) * power_of_two(exponent - half)
}

/// Decode REAL contents (X.690 8.5) to an `f64`.
///
/// Base-10 (ISO 6093) forms are accepted under BER only: an `f64` cannot
/// reproduce them, so they could not be re-encoded faithfully.
pub fn decode_real(content: &[u8], rules: Rules) -> Result<f64> {
    let Some((&first, rest)) = content.split_first() else {
        return Ok(0.0);
    };
    if first & 0x80 != 0 {
        let sign = if first & 0x40 != 0 { -1.0 } else { 1.0 };
        let base_shift: i64 = match (first >> 4) & 0x03 {
            0 => 1,
            1 => 3,
            2 => 4,
            _ => return err(ErrorKind::Malformed, "REAL uses a reserved base"),
        };
        let scale = i64::from((first >> 2) & 0x03);
        let (exp_len, rest) = match first & 0x03 {
            3 => {
                let Some((&n, rest)) = rest.split_first() else {
                    return err(ErrorKind::Malformed, "REAL exponent length is missing");
                };
                (usize::from(n), rest)
            }
            n => (usize::from(n) + 1, rest),
        };
        if exp_len == 0 || rest.len() <= exp_len {
            return err(ErrorKind::Malformed, "REAL exponent or mantissa is missing");
        }
        let (exp_bytes, mantissa_bytes) = rest.split_at(exp_len);
        if exp_len > 4 {
            return err(
                ErrorKind::Unsupported,
                "REAL exponent is longer than 4 octets",
            );
        }
        let mut exponent: i64 = if exp_bytes[0] & 0x80 != 0 { -1 } else { 0 };
        for b in exp_bytes {
            exponent = (exponent << 8) | i64::from(*b);
        }
        let significant: Vec<u8> = mantissa_bytes
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        if significant.len() > 8 {
            return err(
                ErrorKind::Unsupported,
                "REAL mantissa is longer than 64 bits",
            );
        }
        let mut mantissa: u64 = 0;
        for b in &significant {
            mantissa = (mantissa << 8) | u64::from(*b);
        }
        if mantissa == 0 {
            return err(
                ErrorKind::Malformed,
                "REAL binary encoding has a zero mantissa",
            );
        }
        let mut exponent = exponent * base_shift + scale;
        let zeros = i64::from(mantissa.trailing_zeros());
        mantissa >>= zeros;
        exponent += zeros;
        if mantissa >= 1 << 53 {
            return err(
                ErrorKind::Unsupported,
                "REAL mantissa needs more than 53 bits and cannot be held in an f64",
            );
        }
        let value = scale_by_power_of_two(mantissa as f64, exponent.clamp(-4000, 4000) as i32);
        if value == 0.0 || value.is_infinite() {
            return err(
                ErrorKind::Unsupported,
                "REAL is outside the range of an f64",
            );
        }
        Ok(sign * value)
    } else if first & 0x40 != 0 {
        if !rest.is_empty() {
            return err(ErrorKind::Malformed, "special REAL value must be one octet");
        }
        match first {
            0x40 => Ok(f64::INFINITY),
            0x41 => Ok(f64::NEG_INFINITY),
            0x42 => Ok(f64::NAN),
            0x43 => Ok(-0.0),
            _ => err(ErrorKind::Malformed, "unknown special REAL value"),
        }
    } else {
        if rules == Rules::Der {
            return err(
                ErrorKind::Unsupported,
                "base-10 REAL encodings are only supported when decoding BER",
            );
        }
        if !(1..=3).contains(&first) {
            return err(ErrorKind::Malformed, "unknown decimal REAL representation");
        }
        let text = std::str::from_utf8(rest)
            .map_err(|_| crate::Error::new(ErrorKind::Malformed, "decimal REAL is not ASCII"))?;
        let normalized = text.trim().replace(',', ".");
        let valid = !normalized.is_empty()
            && normalized
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'E' | b'e'));
        match normalized.parse::<f64>() {
            Ok(v) if valid && v.is_finite() => Ok(v),
            _ => err(ErrorKind::Malformed, "decimal REAL is not a valid number"),
        }
    }
}

/// Encode an `f64` in the canonical binary form (X.690 11.3): base 2, odd
/// mantissa, no scaling factor.
pub fn encode_real(value: f64) -> Vec<u8> {
    if value.is_nan() {
        return vec![0x42];
    }
    if value == f64::INFINITY {
        return vec![0x40];
    }
    if value == f64::NEG_INFINITY {
        return vec![0x41];
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            vec![0x43]
        } else {
            Vec::new()
        };
    }
    let bits = value.to_bits();
    let negative = bits >> 63 != 0;
    let raw_exponent = ((bits >> 52) & 0x7FF) as i32;
    let fraction = bits & 0x000F_FFFF_FFFF_FFFF;
    let (mut mantissa, mut exponent) = if raw_exponent == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1 << 52), raw_exponent - 1075)
    };
    let zeros = mantissa.trailing_zeros();
    mantissa >>= zeros;
    exponent += zeros as i32;

    let exponent_bytes = BigInt::from(exponent).to_signed_bytes_be();
    let mut out = vec![0x80 | if negative { 0x40 } else { 0 } | (exponent_bytes.len() as u8 - 1)];
    out.extend_from_slice(&exponent_bytes);
    let mantissa_bytes = mantissa.to_be_bytes();
    let skip = mantissa_bytes.iter().take_while(|b| **b == 0).count();
    out.extend_from_slice(&mantissa_bytes[skip..]);
    out
}

/// Decode primitive BIT STRING contents into `(bytes, bit_len)`.
pub fn decode_bit_string(content: &[u8]) -> Result<(Vec<u8>, usize)> {
    let Some((&unused, data)) = content.split_first() else {
        return err(ErrorKind::Malformed, "BIT STRING has no contents octets");
    };
    if unused > 7 || (data.is_empty() && unused != 0) {
        return err(
            ErrorKind::Malformed,
            "BIT STRING has an invalid unused-bits count",
        );
    }
    let mut bytes = data.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last &= 0xFFu8 << unused;
    }
    Ok((bytes, data.len() * 8 - usize::from(unused)))
}

pub fn encode_bit_string(bytes: &[u8], bit_len: usize) -> Result<Vec<u8>> {
    if bytes.len() != bit_len.div_ceil(8) {
        return err(
            ErrorKind::InvalidValue,
            "BIT STRING length does not match its octets",
        );
    }
    let unused = bytes.len() * 8 - bit_len;
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(unused as u8);
    out.extend_from_slice(bytes);
    if let Some(last) = out.last_mut() {
        if unused > 0 {
            *last &= 0xFFu8 << unused;
        }
    }
    Ok(out)
}

/// The restricted character string types (X.680 clause 41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringKind {
    Utf8,
    Numeric,
    Printable,
    Ia5,
    Visible,
    Bmp,
    Universal,
    /// TeletexString / T61String, read as ISO 8859-1.
    Teletex,
    /// VideotexString, read as ISO 8859-1.
    Videotex,
    /// GraphicString, read as ISO 8859-1.
    Graphic,
    /// GeneralString, read as ISO 8859-1.
    General,
}

impl StringKind {
    pub fn universal_tag_number(self) -> u32 {
        match self {
            StringKind::Utf8 => 12,
            StringKind::Numeric => 18,
            StringKind::Printable => 19,
            StringKind::Teletex => 20,
            StringKind::Videotex => 21,
            StringKind::Ia5 => 22,
            StringKind::Graphic => 25,
            StringKind::Visible => 26,
            StringKind::General => 27,
            StringKind::Universal => 28,
            StringKind::Bmp => 30,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            StringKind::Utf8 => "UTF8String",
            StringKind::Numeric => "NumericString",
            StringKind::Printable => "PrintableString",
            StringKind::Teletex => "TeletexString",
            StringKind::Videotex => "VideotexString",
            StringKind::Ia5 => "IA5String",
            StringKind::Graphic => "GraphicString",
            StringKind::Visible => "VisibleString",
            StringKind::General => "GeneralString",
            StringKind::Universal => "UniversalString",
            StringKind::Bmp => "BMPString",
        }
    }

    fn allows(self, c: char) -> bool {
        match self {
            StringKind::Utf8 | StringKind::Universal => true,
            StringKind::Bmp => (c as u32) <= 0xFFFF,
            StringKind::Numeric => c.is_ascii_digit() || c == ' ',
            StringKind::Printable => c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c),
            StringKind::Ia5 => c.is_ascii(),
            StringKind::Visible => (' '..='~').contains(&c),
            StringKind::Teletex
            | StringKind::Videotex
            | StringKind::Graphic
            | StringKind::General => (c as u32) <= 0xFF,
        }
    }
}

pub fn decode_string(kind: StringKind, content: &[u8]) -> Result<String> {
    let bad =
        |what: &str| crate::Error::new(ErrorKind::InvalidValue, format!("{} {what}", kind.name()));
    let text: String = match kind {
        StringKind::Utf8 => std::str::from_utf8(content)
            .map_err(|_| bad("is not valid UTF-8"))?
            .to_string(),
        StringKind::Bmp => {
            if !content.len().is_multiple_of(2) {
                return Err(bad("has an odd number of octets"));
            }
            let units: Vec<u16> = content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            // BMPString is UCS-2: surrogates are not characters.
            char::decode_utf16(units)
                .collect::<std::result::Result<String, _>>()
                .map_err(|_| bad("contains a surrogate code unit"))?
        }
        StringKind::Universal => {
            if !content.len().is_multiple_of(4) {
                return Err(bad("length is not a multiple of four octets"));
            }
            content
                .as_chunks::<4>()
                .0
                .iter()
                .map(|quad| char::from_u32(u32::from_be_bytes(*quad)))
                .collect::<Option<String>>()
                .ok_or_else(|| bad("contains an invalid code point"))?
        }
        _ => content.iter().map(|b| char::from(*b)).collect(),
    };
    match text.chars().find(|c| !kind.allows(*c)) {
        Some(c) => Err(bad(&format!("cannot contain {c:?}"))),
        None => Ok(text),
    }
}

pub fn encode_string(kind: StringKind, text: &str) -> Result<Vec<u8>> {
    if let Some(c) = text.chars().find(|c| !kind.allows(*c)) {
        return err(
            ErrorKind::InvalidValue,
            format!("{} cannot contain {c:?}", kind.name()),
        );
    }
    Ok(match kind {
        StringKind::Utf8 => text.as_bytes().to_vec(),
        StringKind::Bmp => text
            .chars()
            .flat_map(|c| (c as u16).to_be_bytes())
            .collect(),
        StringKind::Universal => text
            .chars()
            .flat_map(|c| (c as u32).to_be_bytes())
            .collect(),
        _ => text.chars().map(|c| c as u8).collect(),
    })
}

/// Syntax and field-range check shared by both time types.
///
/// UTCTime is `YYMMDDhhmm[ss](Z|+hhmm|-hhmm)`; GeneralizedTime is
/// `YYYYMMDDhh[mm[ss]][(.|,)f...][Z|+hh[mm]|-hh[mm]]`.
fn valid_time(text: &str, generalized: bool) -> bool {
    let bytes = text.as_bytes();
    let digits = |from: usize, n: usize| -> Option<u32> {
        let part = bytes.get(from..from + n)?;
        part.iter().try_fold(0u32, |acc, b| {
            b.is_ascii_digit().then(|| acc * 10 + u32::from(b - b'0'))
        })
    };
    let year_len = if generalized { 4 } else { 2 };
    let fields = (
        digits(0, year_len),
        digits(year_len, 2),
        digits(year_len + 2, 2),
        digits(year_len + 4, 2),
    );
    let (Some(_), Some(month), Some(day), Some(hour)) = fields else {
        return false;
    };
    let month_days = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&month) || day == 0 || day > month_days[month as usize - 1] || hour > 23 {
        return false;
    }
    let mut pos = year_len + 6;
    let mut optional_fields = 0;
    while optional_fields < 2 {
        match digits(pos, 2) {
            Some(v) if v <= 59 => {
                pos += 2;
                optional_fields += 1;
            }
            Some(_) => return false,
            None => break,
        }
    }
    if !generalized && optional_fields == 0 {
        return false; // minutes are mandatory in UTCTime
    }
    if generalized && matches!(bytes.get(pos), Some(b'.' | b',')) {
        let start = pos + 1;
        pos = start;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == start {
            return false;
        }
    }
    match bytes.get(pos) {
        None => generalized,
        Some(b'Z') => pos + 1 == bytes.len(),
        Some(b'+' | b'-') => {
            let zone = &bytes[pos + 1..];
            let zone_ok =
                |from: usize, max: u32| digits(pos + 1 + from, 2).is_some_and(|v| v <= max);
            match zone.len() {
                4 => zone_ok(0, 23) && zone_ok(2, 59),
                2 => generalized && zone_ok(0, 23),
                _ => false,
            }
        }
        Some(_) => false,
    }
}

/// Validate UTCTime text (X.680 clause 47); under DER require `YYMMDDhhmmssZ`.
pub fn check_utc_time(text: &str, rules: Rules) -> Result<()> {
    if !valid_time(text, false) {
        return err(
            ErrorKind::InvalidValue,
            format!("{text:?} is not a valid UTCTime"),
        );
    }
    if rules == Rules::Der
        && !(text.len() == 13
            && text.ends_with('Z')
            && text[..12].bytes().all(|b| b.is_ascii_digit()))
    {
        return err(
            ErrorKind::NotDer,
            format!("UTCTime {text:?} is not in the DER form YYMMDDhhmmssZ"),
        );
    }
    Ok(())
}

/// Validate GeneralizedTime text (X.680 clause 46); under DER require
/// `YYYYMMDDhhmmss[.f]Z` with no trailing zeros in the fraction.
pub fn check_generalized_time(text: &str, rules: Rules) -> Result<()> {
    if !valid_time(text, true) {
        return err(
            ErrorKind::InvalidValue,
            format!("{text:?} is not a valid GeneralizedTime"),
        );
    }
    if rules == Rules::Der {
        let bytes = text.as_bytes();
        let core_ok = bytes.len() >= 15
            && bytes[..14].iter().all(|b| b.is_ascii_digit())
            && bytes[bytes.len() - 1] == b'Z';
        let fraction_ok = core_ok && {
            let fraction = &bytes[14..bytes.len() - 1];
            fraction.is_empty()
                || (fraction[0] == b'.'
                    && fraction.len() > 1
                    && fraction[1..].iter().all(|b| b.is_ascii_digit())
                    && fraction[fraction.len() - 1] != b'0')
        };
        if !fraction_ok {
            return err(
                ErrorKind::NotDer,
                format!("GeneralizedTime {text:?} is not in the DER form YYYYMMDDhhmmss[.f]Z"),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_minimal_twos_complement() {
        let cases: [(i64, &[u8]); 8] = [
            (0, &[0x00]),
            (127, &[0x7F]),
            (128, &[0x00, 0x80]),
            (200, &[0x00, 0xC8]),
            (255, &[0x00, 0xFF]),
            (256, &[0x01, 0x00]),
            (-2, &[0xFE]),
            (-129, &[0xFF, 0x7F]),
        ];
        for (n, bytes) in cases {
            assert_eq!(encode_integer(&BigInt::from(n)), bytes, "{n}");
            assert_eq!(decode_integer(bytes).unwrap(), BigInt::from(n));
        }
        assert!(decode_integer(&[]).is_err());
    }

    #[test]
    fn oids() {
        // 1.2.840.113549 (rsadsi)
        let bytes = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D];
        assert_eq!(decode_oid(&bytes).unwrap(), [1, 2, 840, 113549]);
        assert_eq!(encode_oid(&[1, 2, 840, 113549]).unwrap(), bytes);
        // 2.999: first subidentifier above 127
        assert_eq!(encode_oid(&[2, 999]).unwrap(), [0x88, 0x37]);
        assert_eq!(decode_oid(&[0x88, 0x37]).unwrap(), [2, 999]);
        assert!(encode_oid(&[1, 40]).is_err());
        assert!(encode_oid(&[3, 1]).is_err());
        assert!(encode_oid(&[1]).is_err());
        assert!(decode_oid(&[0x2A, 0x80, 0x01]).is_err());
        assert!(decode_oid(&[0x2A, 0x86]).is_err());
    }

    #[test]
    fn reals() {
        assert_eq!(encode_real(0.0), [] as [u8; 0]);
        assert_eq!(encode_real(-0.0), [0x43]);
        assert_eq!(encode_real(1.0), [0x80, 0x00, 0x01]);
        assert_eq!(encode_real(-0.5), [0xC0, 0xFF, 0x01]);
        assert_eq!(encode_real(10.0), [0x80, 0x01, 0x05]);
        for v in [
            1.0,
            -0.5,
            10.0,
            0.1,
            f64::MAX,
            f64::MIN_POSITIVE,
            5e-324,
            -123456.789e30,
        ] {
            assert_eq!(decode_real(&encode_real(v), Rules::Der).unwrap(), v);
        }
        assert!(decode_real(&encode_real(f64::NAN), Rules::Der)
            .unwrap()
            .is_nan());
        // base 16 with a scaling factor: 3 * 2^1 * 16^1 = 96
        assert_eq!(decode_real(&[0xA4, 0x01, 0x03], Rules::Ber).unwrap(), 96.0);
        // ISO 6093 NR3
        assert_eq!(decode_real(b"\x03125.E-2", Rules::Ber).unwrap(), 1.25);
        assert!(decode_real(b"\x03125.E-2", Rules::Der).is_err());
    }

    #[test]
    fn powers_of_two_are_exact() {
        assert_eq!(power_of_two(0), 1.0);
        assert_eq!(power_of_two(-1), 0.5);
        assert_eq!(power_of_two(10), 1024.0);
        assert_eq!(power_of_two(-1074), 5e-324);
        assert_eq!(power_of_two(-1022), f64::MIN_POSITIVE);
        assert_eq!(power_of_two(1023) * (2.0 - f64::EPSILON), f64::MAX);
        assert_eq!(power_of_two(-1075), 0.0);
        assert_eq!(power_of_two(1024), f64::INFINITY);
        assert_eq!(scale_by_power_of_two(3.0, -1074), 1.5e-323);
        assert_eq!(scale_by_power_of_two(1.0, 1023), power_of_two(1023));
    }

    #[test]
    fn strings() {
        assert!(encode_string(StringKind::Printable, "Jones & Co").is_err());
        assert!(encode_string(StringKind::Numeric, "12 34").is_ok());
        assert_eq!(
            encode_string(StringKind::Bmp, "hi").unwrap(),
            [0, b'h', 0, b'i']
        );
        assert_eq!(
            decode_string(StringKind::Bmp, &[0x26, 0x3A]).unwrap(),
            "\u{263A}"
        );
        assert!(decode_string(StringKind::Bmp, &[0xD8, 0x00]).is_err());
        assert!(encode_string(StringKind::Bmp, "\u{1F600}").is_err());
        assert_eq!(decode_string(StringKind::Teletex, &[0xE9]).unwrap(), "é");
        assert!(decode_string(StringKind::Utf8, &[0xFF]).is_err());
    }

    #[test]
    fn times() {
        check_utc_time("240211120000Z", Rules::Der).unwrap();
        assert_eq!(
            check_utc_time("2402111200Z", Rules::Der).unwrap_err().kind,
            ErrorKind::NotDer
        );
        check_utc_time("2402111200Z", Rules::Ber).unwrap();
        assert!(check_utc_time("241311120000Z", Rules::Ber).is_err());
        assert!(check_utc_time("24021112Z", Rules::Ber).is_err());
        check_utc_time("2402111200+0130", Rules::Ber).unwrap();
        assert!(check_utc_time("240211120000", Rules::Ber).is_err());
        check_generalized_time("20240211120000,25-05", Rules::Ber).unwrap();
        check_generalized_time("2024021112", Rules::Ber).unwrap();
        assert!(check_generalized_time("20240230120000Z", Rules::Ber).is_err());
        assert!(check_generalized_time("20240211120000.Z", Rules::Ber).is_err());
        check_generalized_time("20240211120000Z", Rules::Der).unwrap();
        check_generalized_time("20240211120000.5Z", Rules::Der).unwrap();
        assert!(check_generalized_time("20240211120000.50Z", Rules::Der).is_err());
        assert!(check_generalized_time("2024021112Z", Rules::Der).is_err());
        check_generalized_time("2024021112Z", Rules::Ber).unwrap();
    }
}
