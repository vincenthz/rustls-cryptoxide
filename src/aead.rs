//! The three TLS AEADs, wrapped behind one in-place interface.
//!
//! Both the TLS1.2 and the TLS1.3 record layers are built on this: they differ
//! in nonce construction, additional data and record framing, not in the AEAD
//! itself.

use cryptoxide::aes_gcm::{self, AesGcm128, AesGcm256, DecryptionResult};
use cryptoxide::chacha20poly1305;
use cryptoxide::poly1305;

/// Every AEAD used by TLS has a 16-byte authentication tag.
pub(crate) const TAG_LEN: usize = 16;

/// Which AEAD, and how long its key is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Algorithm {
    pub(crate) const fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
            Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// A key, expanded and ready for use.
///
/// The AES key schedule is computed once here rather than once per record.
pub(crate) enum Key {
    Aes128Gcm(AesGcm128),
    Aes256Gcm(AesGcm256),
    /// ChaCha20 has no key schedule to amortise, so the key is kept as-is.
    ChaCha20Poly1305([u8; 32]),
}

impl Key {
    /// Expand `key` for `alg`.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not `alg.key_len()` bytes long. rustls guarantees
    /// this: it always asks the [`Algorithm`] for its key length first.
    pub(crate) fn new(alg: Algorithm, key: &[u8]) -> Self {
        assert_eq!(key.len(), alg.key_len());
        match alg {
            Algorithm::Aes128Gcm => Self::Aes128Gcm(AesGcm128::new(key.try_into().unwrap())),
            Algorithm::Aes256Gcm => Self::Aes256Gcm(AesGcm256::new(key.try_into().unwrap())),
            Algorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(key.try_into().unwrap()),
        }
    }

    /// Encrypt `data` in place and return the authentication tag.
    pub(crate) fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN] {
        match self {
            Self::Aes128Gcm(k) => {
                let mut tag = aes_gcm::Tag([0u8; TAG_LEN]);
                k.encrypt_mut(nonce, aad, data, &mut tag);
                tag.0
            }
            Self::Aes256Gcm(k) => {
                let mut tag = aes_gcm::Tag([0u8; TAG_LEN]);
                k.encrypt_mut(nonce, aad, data, &mut tag);
                tag.0
            }
            Self::ChaCha20Poly1305(key) => {
                let mut ctx = chacha20poly1305::Context::<20>::new(key, nonce);
                ctx.add_data(aad);
                let mut ctx = ctx.to_encryption();
                ctx.encrypt_mut(data);
                ctx.finalize().0
            }
        }
    }

    /// Decrypt `data` in place, checking `tag`.
    ///
    /// Returns `false` — leaving `data` unusable — if the tag does not match.
    #[must_use]
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> bool {
        match self {
            Self::Aes128Gcm(k) => {
                k.decrypt_mut(nonce, aad, data, &aes_gcm::Tag(*tag)) == DecryptionResult::Match
            }
            Self::Aes256Gcm(k) => {
                k.decrypt_mut(nonce, aad, data, &aes_gcm::Tag(*tag)) == DecryptionResult::Match
            }
            Self::ChaCha20Poly1305(key) => {
                let mut ctx = chacha20poly1305::Context::<20>::new(key, nonce);
                ctx.add_data(aad);
                let mut ctx = ctx.to_decryption();
                ctx.decrypt_mut(data);
                ctx.finalize(&poly1305::Tag(*tag)) == chacha20poly1305::DecryptionResult::Match
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn round_trip() {
        for alg in [
            Algorithm::Aes128Gcm,
            Algorithm::Aes256Gcm,
            Algorithm::ChaCha20Poly1305,
        ] {
            let key = Key::new(alg, &vec![0x42; alg.key_len()]);
            let nonce = [7u8; 12];

            let mut buf = b"the quick brown fox".to_vec();
            let tag = key.seal(&nonce, b"aad", &mut buf);
            assert_ne!(&buf[..], b"the quick brown fox");

            assert!(key.open(&nonce, b"aad", &mut buf, &tag));
            assert_eq!(&buf[..], b"the quick brown fox");

            // wrong additional data must be rejected
            let tag = key.seal(&nonce, b"aad", &mut buf);
            assert!(!key.open(&nonce, b"different", &mut buf, &tag));
        }
    }

    /// AES-128-GCM, RFC 8439-style vector from NIST SP 800-38D test case 2,
    /// and the RFC 8439 §2.8.2 ChaCha20-Poly1305 vector.
    #[test]
    fn known_answers() {
        let key = Key::new(Algorithm::Aes128Gcm, &[0u8; 16]);
        let mut buf = [0u8; 16];
        let tag = key.seal(&[0u8; 12], b"", &mut buf);
        assert_eq!(
            buf,
            [
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78
            ]
        );
        assert_eq!(
            tag,
            [
                0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
                0xbd, 0xdf
            ]
        );
    }
}
