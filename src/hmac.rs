//! HMAC over the SHA-2 family.
//!
//! All of it is `cryptoxide::hmac::Context`, which is generic over
//! [`cryptoxide::hmac::Algorithm`]; nothing here is more than a rustls
//! [`Hmac`] wrapper around it. cryptoxide 0.6.5 added the SHA-384 instance
//! that TLS needs for `TLS13_AES_256_GCM_SHA384`'s HKDF and for the TLS1.2
//! SHA-384 PRF, which until then had to be written here.
//!
//! rustls builds both HKDF (TLS1.3) and the PRF (TLS1.2) out of these, via
//! [`rustls::crypto::tls13::HkdfUsingHmac`] and
//! [`rustls::crypto::tls12::PrfUsingHmac`].

use alloc::boxed::Box;
use core::marker::PhantomData;

use cryptoxide::hashing::sha2;
use cryptoxide::hmac;
use rustls::crypto::hmac::{Hmac, Key, Tag};

/// HMAC-SHA256
pub struct HmacSha256;
/// HMAC-SHA384
pub struct HmacSha384;
/// HMAC-SHA512
pub struct HmacSha512;

impl Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacKey::<sha2::Sha256>::new(key))
    }

    fn hash_output_len(&self) -> usize {
        <sha2::Sha256 as hmac::Algorithm>::OUTPUT_SIZE
    }
}

impl Hmac for HmacSha384 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacKey::<sha2::Sha384>::new(key))
    }

    fn hash_output_len(&self) -> usize {
        <sha2::Sha384 as hmac::Algorithm>::OUTPUT_SIZE
    }
}

impl Hmac for HmacSha512 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacKey::<sha2::Sha512>::new(key))
    }

    fn hash_output_len(&self) -> usize {
        <sha2::Sha512 as hmac::Algorithm>::OUTPUT_SIZE
    }
}

/// A prepared HMAC key.
///
/// `cryptoxide::hmac::Context` absorbs the padded key at construction, so
/// signing a message is a clone of that context plus the message — the key
/// schedule is not redone per record.
struct HmacKey<A: hmac::Algorithm> {
    context: hmac::Context<A>,
    _algorithm: PhantomData<A>,
}

impl<A: hmac::Algorithm> HmacKey<A> {
    fn new(key: &[u8]) -> Self {
        Self {
            context: hmac::Context::new(key),
            _algorithm: PhantomData,
        }
    }
}

impl<A> Key for HmacKey<A>
where
    A: hmac::Algorithm + Send + Sync + 'static,
    A::Context: Send + Sync,
{
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        let mut context = self.context.clone();
        context.update(first);
        for part in middle {
            context.update(part);
        }
        context.update(last);

        let mut out = [0u8; Tag::MAX_LEN];
        context.finalize_at(&mut out[..A::OUTPUT_SIZE]);
        Tag::new(&out[..A::OUTPUT_SIZE])
    }

    fn tag_len(&self) -> usize {
        A::OUTPUT_SIZE
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// RFC 4231 test case 2.
    #[test]
    fn rfc4231_case2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";

        assert_eq!(
            HmacSha256.with_key(key).sign(&[data]).as_ref(),
            &[
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43,
            ]
        );
        assert_eq!(
            HmacSha384.with_key(key).sign(&[data]).as_ref(),
            &[
                0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31, 0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a,
                0x6b, 0x1b, 0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47, 0xe4, 0x2e, 0xc3, 0x73,
                0x63, 0x22, 0x44, 0x5e, 0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7, 0x8b, 0x32,
                0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49,
            ]
        );
        assert_eq!(
            HmacSha512.with_key(key).sign(&[data]).as_ref(),
            &[
                0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2, 0xe3, 0x95, 0xfb, 0xe7, 0x3b, 0x56,
                0xe0, 0xa3, 0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6, 0x10, 0x27, 0x0c, 0xd7,
                0xea, 0x25, 0x05, 0x54, 0x97, 0x58, 0xbf, 0x75, 0xc0, 0x5a, 0x99, 0x4a, 0x6d, 0x03,
                0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd, 0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b,
                0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37,
            ]
        );
    }

    /// RFC 4231 test case 6: a key longer than the block size, which must be
    /// hashed down first.  For SHA-384 that path is [`Sha384::init`]'s, so
    /// this is the case that would catch a mistake there.
    #[test]
    fn rfc4231_case6_long_key() {
        let key = [0xaa; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";

        assert_eq!(
            HmacSha256.with_key(&key).sign(&[data]).as_ref(),
            &[
                0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
                0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
                0x0e, 0xe3, 0x7f, 0x54,
            ]
        );
        assert_eq!(
            HmacSha384.with_key(&key).sign(&[data]).as_ref(),
            &[
                0x4e, 0xce, 0x08, 0x44, 0x85, 0x81, 0x3e, 0x90, 0x88, 0xd2, 0xc6, 0x3a, 0x04, 0x1b,
                0xc5, 0xb4, 0x4f, 0x9e, 0xf1, 0x01, 0x2a, 0x2b, 0x58, 0x8f, 0x3c, 0xd1, 0x1f, 0x05,
                0x03, 0x3a, 0xc4, 0xc6, 0x0c, 0x2e, 0xf6, 0xab, 0x40, 0x30, 0xfe, 0x82, 0x96, 0x24,
                0x8d, 0xf1, 0x63, 0xf4, 0x49, 0x52,
            ]
        );
    }

    /// RFC 4231 test case 7: a key *and* a message longer than the block size.
    #[test]
    fn rfc4231_case7() {
        let key = [0xaa; 131];
        let data: &[u8] = b"This is a test using a larger than block-size key and a \
             larger than block-size data. The key needs to be hashed before \
             being used by the HMAC algorithm.";

        assert_eq!(
            HmacSha384.with_key(&key).sign(&[data]).as_ref(),
            &[
                0x66, 0x17, 0x17, 0x8e, 0x94, 0x1f, 0x02, 0x0d, 0x35, 0x1e, 0x2f, 0x25, 0x4e, 0x8f,
                0xd3, 0x2c, 0x60, 0x24, 0x20, 0xfe, 0xb0, 0xb8, 0xfb, 0x9a, 0xdc, 0xce, 0xbb, 0x82,
                0x46, 0x1e, 0x99, 0xc5, 0xa6, 0x78, 0xcc, 0x31, 0xe7, 0x99, 0x17, 0x6d, 0x38, 0x60,
                0xe6, 0x11, 0x0c, 0x46, 0x52, 0x3e,
            ]
        );
    }

    /// `sign_concat` must be equivalent to signing the concatenation.
    #[test]
    fn concat_equivalence() {
        for hmac in [
            &HmacSha256 as &dyn Hmac,
            &HmacSha384 as &dyn Hmac,
            &HmacSha512 as &dyn Hmac,
        ] {
            let key = hmac.with_key(b"key");
            let split = key.sign_concat(b"one", &[b"two", b"three"], b"four");
            let whole = key.sign(&[b"onetwothreefour"]);
            assert_eq!(split.as_ref(), whole.as_ref());
            assert_eq!(key.tag_len(), hmac.hash_output_len());
        }
    }

    /// HMAC-SHA384 built from cryptoxide's SHA-384 hash directly, which is
    /// the definition its `hmac::Algorithm` instance is supposed to satisfy.
    ///
    /// The RFC 4231 vectors above are the authority; this one exists because
    /// it fails in a way that says *where* — the padded key, the nesting, or
    /// the hash — rather than just reporting a wrong tag.
    #[test]
    fn sha384_matches_the_definition() {
        let key = b"a short key";
        let message = b"the message";

        let mut k = [0u8; 128];
        k[..key.len()].copy_from_slice(key);

        let inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();

        let inner_digest = sha2::Context384::new()
            .update(&inner)
            .update(message)
            .finalize();
        let expected = sha2::Context384::new()
            .update(&outer)
            .update(&inner_digest)
            .finalize();

        assert_eq!(
            HmacSha384.with_key(key).sign(&[message]).as_ref(),
            &expected
        );
    }
}
