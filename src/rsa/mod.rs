//! RSA signature *verification*: PKCS#1 v1.5 and PSS, per RFC 8017.
//!
//! Neither `cryptoxide` nor `eccoxide` implements RSA, so the public
//! operation is built here on a small Montgomery exponentiation
//! ([`bigint`]) plus `cryptoxide`'s SHA-2.
//!
//! Verification is enough to let a client authenticate the overwhelming
//! majority of real-world server certificates, which are RSA. Producing RSA
//! signatures is deliberately **not** implemented: that is a private-key
//! operation, and doing it safely needs blinding and constant-time
//! arithmetic that this module does not provide. A server using this
//! provider therefore needs an ECDSA or Ed25519 key.

mod bigint;

use alloc::vec::Vec;

use cryptoxide::hashing::sha2;

use crate::der;

/// Accepted modulus sizes, matching the `RSA_*_2048_8192_*` algorithm names
/// used by webpki.
const MIN_MODULUS_BITS: usize = 2048;
const MAX_MODULUS_BITS: usize = 8192;

/// A public exponent wider than this is rejected: it is never seen in
/// practice (65537 is 17 bits) and bounds the work an attacker can ask for.
const MAX_EXPONENT_BITS: usize = 64;

/// Which SHA-2 variant a signature scheme uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// `hLen` in RFC 8017 terms.
    const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($cx:ty) => {{
                let mut ctx = <$cx>::new();
                for part in parts {
                    ctx.update_mut(part);
                }
                ctx.finalize().to_vec()
            }};
        }

        match self {
            Self::Sha256 => run!(sha2::Context256),
            Self::Sha384 => run!(sha2::Context384),
            Self::Sha512 => run!(sha2::Context512),
        }
    }

    /// The DER prefix of the `DigestInfo` that PKCS#1 v1.5 signs, i.e.
    /// everything up to the digest itself (RFC 8017 section 9.2, note 1).
    const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// An RSA public key, parsed and ready to verify with.
pub(crate) struct PublicKey {
    modulus: bigint::Modulus,
    exponent: Vec<u8>,
}

impl PublicKey {
    /// Parse `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent
    /// INTEGER }` (RFC 8017 A.1.1), which is what the `subjectPublicKey` of
    /// an `rsaEncryption` key contains.
    pub(crate) fn from_der(der_bytes: &[u8]) -> Option<Self> {
        let mut seq = der::Reader::nested(der_bytes, der::SEQUENCE)?;
        let modulus = seq.read_unsigned_integer()?;
        let exponent = seq.read_unsigned_integer()?;
        seq.end()?;

        let modulus = bigint::Modulus::from_be_bytes(modulus)?;
        if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&modulus.bits()) {
            return None;
        }

        // RFC 8017 requires 3 <= e < n and, since n is odd, e must be odd for
        // the exponentiation to be a bijection.
        let e_bits = 8 * exponent.len() - exponent.first()?.leading_zeros() as usize;
        if !(2..=MAX_EXPONENT_BITS).contains(&e_bits) || exponent.last()? & 1 == 0 {
            return None;
        }

        Some(Self {
            modulus,
            exponent: exponent.to_vec(),
        })
    }

    /// `s^e mod n`, as exactly `k` bytes, where `k` is the modulus length.
    ///
    /// Returns `None` unless the signature is exactly `k` bytes and below the
    /// modulus, as RFC 8017 requires.
    fn public_op(&self, signature: &[u8]) -> Option<Vec<u8>> {
        if signature.len() != self.modulus.len_bytes() {
            return None;
        }
        self.modulus.modexp(signature, &self.exponent)
    }

    /// RSASSA-PKCS1-v1_5-VERIFY (RFC 8017 section 8.2.2).
    pub(crate) fn verify_pkcs1(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(em) = self.public_op(signature) else {
            return false;
        };

        let prefix = hash.digest_info_prefix();
        let digest = hash.digest(&[message]);
        let t_len = prefix.len() + digest.len();

        // EM = 0x00 || 0x01 || PS || 0x00 || T, with PS at least 8 bytes of
        // 0xff.
        let Some(ps_len) = em.len().checked_sub(t_len + 3) else {
            return false;
        };
        if ps_len < 8 {
            return false;
        }

        let mut expected = Vec::with_capacity(em.len());
        expected.extend_from_slice(&[0x00, 0x01]);
        expected.resize(2 + ps_len, 0xff);
        expected.push(0x00);
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(&digest);

        bytes_eq(&em, &expected)
    }

    /// RSASSA-PSS-VERIFY (RFC 8017 section 8.1.2), with MGF1 over the same
    /// hash and a salt as long as the digest — the parameters TLS and the web
    /// PKI use.
    pub(crate) fn verify_pss(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(raw) = self.public_op(signature) else {
            return false;
        };

        let h_len = hash.len();
        let s_len = h_len;

        // emBits is one less than the modulus bit length, so EM can be one
        // byte shorter than the modulus.
        let em_bits = self.modulus.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        let Some(leading) = raw.len().checked_sub(em_len) else {
            return false;
        };

        // Any bytes of the integer above emLen must be zero.
        if raw[..leading].iter().any(|b| *b != 0) {
            return false;
        }
        let em = &raw[leading..];

        // EM = maskedDB || H || 0xbc
        let Some(db_len) = em_len.checked_sub(h_len + 1) else {
            return false;
        };
        if db_len < s_len + 1 {
            return false;
        }
        if em[em_len - 1] != 0xbc {
            return false;
        }

        let (masked_db, h) = em[..em_len - 1].split_at(db_len);
        let db_mask = mgf1(hash, h, db_len);

        let mut db: Vec<u8> = masked_db.iter().zip(&db_mask).map(|(a, b)| a ^ b).collect();

        // The bits of DB above emBits are not part of the encoding.
        db[0] &= 0xffu8 >> (8 * em_len - em_bits);

        // DB = PS || 0x01 || salt, PS being zeroes.
        let (padding, salt) = db.split_at(db_len - s_len);
        if padding[..padding.len() - 1].iter().any(|b| *b != 0)
            || padding[padding.len() - 1] != 0x01
        {
            return false;
        }

        // H' = Hash(0x00 * 8 || mHash || salt)
        let m_hash = hash.digest(&[message]);
        let expected = hash.digest(&[&[0u8; 8], &m_hash, salt]);

        bytes_eq(h, &expected)
    }
}

/// MGF1 (RFC 8017 appendix B.2.1).
fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + hash.len());
    let mut counter = 0u32;
    while out.len() < len {
        out.extend_from_slice(&hash.digest(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Length-independent, value-independent byte comparison.
///
/// Nothing here is secret, but comparing padded signature encodings without
/// an early exit costs nothing and avoids having to think about it.
fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// A well-formed odd modulus of `bits` bits.
    fn modulus_of(bits: usize) -> Vec<u8> {
        let mut n = vec![0xffu8; bits / 8];
        n[0] = 0x80 | (n[0] & 0x7f);
        n[bits / 8 - 1] = 0x8d;
        n
    }

    #[test]
    fn accepts_only_moduli_in_range() {
        let e = [0x01u8, 0x00, 0x01];
        assert!(PublicKey::from_der(&rsa_public_key_der(&modulus_of(1024), &e)).is_none());
        assert!(PublicKey::from_der(&rsa_public_key_der(&modulus_of(2048), &e)).is_some());
        assert!(PublicKey::from_der(&rsa_public_key_der(&modulus_of(4096), &e)).is_some());
        assert!(PublicKey::from_der(&rsa_public_key_der(&modulus_of(8192), &e)).is_some());
        assert!(PublicKey::from_der(&rsa_public_key_der(&modulus_of(16384), &e)).is_none());
    }

    #[test]
    fn rejects_unusable_exponents() {
        let n = modulus_of(2048);
        // Even, and so not invertible modulo an odd number of divisors.
        assert!(PublicKey::from_der(&rsa_public_key_der(&n, &[0x04])).is_none());
        // Below 3.
        assert!(PublicKey::from_der(&rsa_public_key_der(&n, &[0x01])).is_none());
        // Absurdly wide.
        assert!(PublicKey::from_der(&rsa_public_key_der(&n, &[0xffu8; 32])).is_none());
        // The two exponents actually in use.
        assert!(PublicKey::from_der(&rsa_public_key_der(&n, &[0x03])).is_some());
        assert!(PublicKey::from_der(&rsa_public_key_der(&n, &[0x01, 0x00, 0x01])).is_some());
    }

    #[test]
    fn rejects_malformed_public_keys() {
        assert!(PublicKey::from_der(&[]).is_none());
        // Trailing garbage after the SEQUENCE.
        let mut der = rsa_public_key_der(&modulus_of(2048), &[0x01, 0x00, 0x01]);
        der.push(0x00);
        assert!(PublicKey::from_der(&der).is_none());
    }

    #[test]
    fn mgf1_matches_reference() {
        // MGF1-SHA256 of "bar" for 50 bytes, from the RustCrypto test suite.
        assert_eq!(
            mgf1(Hash::Sha256, b"bar", 50),
            vec![
                0x38, 0x25, 0x76, 0xa7, 0x84, 0x10, 0x21, 0xcc, 0x28, 0xfc, 0x4c, 0x09, 0x48, 0x75,
                0x3f, 0xb8, 0x31, 0x20, 0x90, 0xce, 0xa9, 0x42, 0xea, 0x4c, 0x4e, 0x73, 0x5d, 0x10,
                0xdc, 0x72, 0x4b, 0x15, 0x5f, 0x9f, 0x60, 0x69, 0xf2, 0x89, 0xd6, 0x1d, 0xac, 0xa0,
                0xcb, 0x81, 0x45, 0x02, 0xef, 0x04, 0xea, 0xe1,
            ]
        );
    }

    /// `RSAPublicKey ::= SEQUENCE { INTEGER, INTEGER }` has exactly the
    /// shape of an ECDSA `Sig-Value`, so the DER writer is reused here.
    fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
        crate::der::encode_ecdsa_signature(n, e)
    }
}
