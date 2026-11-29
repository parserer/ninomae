//! Minimal PEM (RFC 7468) reading, so encoded files can be given in either
//! binary or textual form.

use crate::error::{err, Error, ErrorKind, Result};
use base64::Engine;

/// Return the binary encoding held in `input`: the contents of its first PEM
/// block if it is PEM text, otherwise `input` itself.
pub fn decode_pem_or_binary(input: &[u8]) -> Result<Vec<u8>> {
    let Some(text) = std::str::from_utf8(input)
        .ok()
        .filter(|t| t.trim_start().starts_with("-----BEGIN "))
    else {
        return Ok(input.to_vec());
    };
    let mut body = String::new();
    let mut inside = false;
    let mut complete = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            inside = true;
        } else if line.starts_with("-----END ") {
            complete = inside;
            break;
        } else if inside {
            body.push_str(line);
        }
    }
    if !complete {
        return err(ErrorKind::Malformed, "PEM block has no END line");
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| {
            Error::new(
                ErrorKind::Malformed,
                format!("PEM block is not valid base64: {e}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_binary() {
        let pem = b"-----BEGIN THING-----\nMAMC\nAQU=\n-----END THING-----\n";
        assert_eq!(
            decode_pem_or_binary(pem).unwrap(),
            [0x30, 0x03, 0x02, 0x01, 0x05]
        );
        assert_eq!(decode_pem_or_binary(&[0x30, 0x00]).unwrap(), [0x30, 0x00]);
        assert!(decode_pem_or_binary(b"-----BEGIN X-----\nMAMC\n").is_err());
        assert!(decode_pem_or_binary(b"-----BEGIN X-----\n!!\n-----END X-----").is_err());
    }
}
