//! Just enough DER to read the structures TLS puts in front of keys and
//! signatures, and to write an ECDSA `Sig-Value`.
//!
//! Everything here is fed attacker-controlled input, so the parser is strict
//! (definite lengths, minimal length encoding, minimal integers) and never
//! panics or allocates on the parse path.

use alloc::vec;
use alloc::vec::Vec;

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OID: u8 = 0x06;
pub(crate) const SEQUENCE: u8 = 0x30;
/// `[0]` in the constructed, context-specific class.
pub(crate) const CONTEXT_0: u8 = 0xa0;

/// A cursor over a sequence of DER values.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// A reader over the contents of the single top-level value of `data`,
    /// which must have tag `tag` and span all of `data`.
    pub(crate) fn nested(data: &'a [u8], tag: u8) -> Option<Self> {
        let mut outer = Self::new(data);
        let inner = outer.read(tag)?;
        outer.end()?;
        Some(Self::new(inner))
    }

    /// Succeeds only if everything has been consumed.
    pub(crate) fn end(&self) -> Option<()> {
        self.data.is_empty().then_some(())
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The bytes not yet read, as encoded.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data
    }

    /// Read the next value, which must have tag `tag`, and return its
    /// contents.
    pub(crate) fn read(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.peek_tag()? != tag {
            return None;
        }
        self.read_any().map(|(_, body)| body)
    }

    /// Read the next value whatever its tag.
    pub(crate) fn read_any(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.data.split_first()?;
        let (&first, rest) = rest.split_first()?;

        let (len, rest) = match first {
            // Short form.
            0x00..=0x7f => (first as usize, rest),
            // Indefinite length is not valid DER.
            0x80 => return None,
            // Long form: the low bits say how many length bytes follow.
            _ => {
                let n = (first & 0x7f) as usize;
                // More than 4 length bytes cannot describe anything we accept.
                if n > 4 || rest.len() < n {
                    return None;
                }
                let (len_bytes, rest) = rest.split_at(n);
                // DER requires the shortest possible encoding.
                if len_bytes[0] == 0x00 {
                    return None;
                }
                let len = len_bytes
                    .iter()
                    .fold(0usize, |acc, b| (acc << 8) | *b as usize);
                if len < 0x80 {
                    return None;
                }
                (len, rest)
            }
        };

        if rest.len() < len {
            return None;
        }
        let (body, remainder) = rest.split_at(len);
        self.data = remainder;
        Some((tag, body))
    }

    /// Read a non-negative `INTEGER`, returning its big-endian magnitude with
    /// no leading zero byte.
    pub(crate) fn read_unsigned_integer(&mut self) -> Option<&'a [u8]> {
        let body = self.read(INTEGER)?;
        match body {
            // Empty is not a valid integer, and a set high bit means negative.
            [] => None,
            [first, ..] if first & 0x80 != 0 => None,
            // A leading zero is only allowed to clear the high bit of the
            // next byte; anything else is a non-minimal encoding.
            [0x00] => Some(body),
            [0x00, second, ..] if second & 0x80 == 0 => None,
            [0x00, rest @ ..] => Some(rest),
            _ => Some(body),
        }
    }
}

/// Write `tag` and `body`'s length, then `body`.
fn write_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        // The shortest big-endian encoding of the length.
        let bytes = len.to_be_bytes();
        let start = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        let bytes = &bytes[start..];
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(body);
}

/// Encode `magnitude` (big-endian, non-negative) as an `INTEGER`.
fn write_unsigned_integer(out: &mut Vec<u8>, magnitude: &[u8]) {
    let trimmed = match magnitude.iter().position(|b| *b != 0) {
        Some(first) => &magnitude[first..],
        None => &[][..],
    };

    match trimmed.first() {
        // Zero is encoded as a single zero byte.
        None => write_tlv(out, INTEGER, &[0x00]),
        // A set high bit would read as negative, so prefix a zero byte.
        Some(b) if b & 0x80 != 0 => {
            let mut body = Vec::with_capacity(trimmed.len() + 1);
            body.push(0x00);
            body.extend_from_slice(trimmed);
            write_tlv(out, INTEGER, &body);
        }
        Some(_) => write_tlv(out, INTEGER, trimmed),
    }
}

/// Encode `SEQUENCE { r INTEGER, s INTEGER }`, the `Sig-Value` of RFC 5480,
/// from the fixed-width big-endian `r` and `s`.
pub(crate) fn encode_ecdsa_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 * (r.len() + s.len() + 3));
    write_unsigned_integer(&mut body, r);
    write_unsigned_integer(&mut body, s);

    let mut out = Vec::with_capacity(body.len() + 4);
    write_tlv(&mut out, SEQUENCE, &body);
    out
}

/// Decode `SEQUENCE { r INTEGER, s INTEGER }`, left-padding each component to
/// `width` bytes.
///
/// Returns `None` if the encoding is not exactly one such sequence, or if a
/// component does not fit in `width` bytes.
pub(crate) fn decode_ecdsa_signature(der: &[u8], width: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut seq = Reader::nested(der, SEQUENCE)?;
    let r = seq.read_unsigned_integer()?;
    let s = seq.read_unsigned_integer()?;
    seq.end()?;

    Some((left_pad(r, width)?, left_pad(s, width)?))
}

fn left_pad(value: &[u8], width: usize) -> Option<Vec<u8>> {
    let offset = width.checked_sub(value.len())?;
    let mut out = vec![0u8; width];
    out[offset..].copy_from_slice(value);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_minimal_lengths() {
        // SEQUENCE with a long-form length that should have been short-form.
        assert!(Reader::new(&[0x30, 0x81, 0x01, 0x00])
            .read(SEQUENCE)
            .is_none());
        // Indefinite length.
        assert!(Reader::new(&[0x30, 0x80, 0x00, 0x00])
            .read(SEQUENCE)
            .is_none());
        // Leading zero in the length bytes.
        assert!(Reader::new(&[0x30, 0x82, 0x00, 0x81])
            .read(SEQUENCE)
            .is_none());
    }

    #[test]
    fn reads_long_form_lengths() {
        let mut der = vec![0x04, 0x81, 0x80];
        der.extend_from_slice(&[0xab; 0x80]);
        assert_eq!(Reader::new(&der).read(OCTET_STRING).unwrap().len(), 0x80);
    }

    #[test]
    fn integer_encoding_rules() {
        // 0
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x00])
                .read_unsigned_integer()
                .unwrap(),
            &[0x00]
        );
        // 0x80 needs the zero prefix, and it is stripped on the way out.
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0x00, 0x80])
                .read_unsigned_integer()
                .unwrap(),
            &[0x80]
        );
        // Negative.
        assert!(Reader::new(&[0x02, 0x01, 0xff])
            .read_unsigned_integer()
            .is_none());
        // Redundant zero prefix.
        assert!(Reader::new(&[0x02, 0x02, 0x00, 0x01])
            .read_unsigned_integer()
            .is_none());
        // Empty.
        assert!(Reader::new(&[0x02, 0x00]).read_unsigned_integer().is_none());
    }

    #[test]
    fn long_values_get_long_form_lengths() {
        // A 2048-bit integer needs a two-byte length, and the high bit of its
        // first byte needs the extra zero prefix.
        let value = [0xffu8; 256];
        let der = encode_ecdsa_signature(&value, &[0x01]);
        let mut seq = Reader::nested(&der, SEQUENCE).unwrap();
        assert_eq!(seq.read_unsigned_integer().unwrap(), &value[..]);
        assert_eq!(seq.read_unsigned_integer().unwrap(), &[0x01]);
        seq.end().unwrap();
    }

    #[test]
    fn ecdsa_signature_round_trip() {
        for (r, s) in [
            ([0x01u8; 32], [0xff; 32]),
            ([0x00; 32], [0x00; 32]),
            ([0x80; 32], [0x7f; 32]),
        ] {
            let der = encode_ecdsa_signature(&r, &s);
            let (r2, s2) = decode_ecdsa_signature(&der, 32).unwrap();
            assert_eq!(r2, r);
            assert_eq!(s2, s);
        }
    }

    #[test]
    fn ecdsa_signature_rejects_trailing_garbage() {
        let mut der = encode_ecdsa_signature(&[1u8; 32], &[2u8; 32]);
        der.push(0);
        assert!(decode_ecdsa_signature(&der, 32).is_none());
    }
}
