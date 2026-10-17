//! The TLS1.2 cipher suites and record layer.
//!
//! Only the AEAD suites are offered: the CBC-and-HMAC suites are not
//! implemented, and neither is static RSA key transport, so every suite here
//! is `ECDHE` with an AEAD.

use alloc::boxed::Box;

use rustls::crypto::cipher::{
    make_tls12_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape,
    MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};

use crate::aead::{self, TAG_LEN};
use crate::hash;
use crate::hmac;

/// Signature schemes usable with the `ECDHE_ECDSA` suites.
static ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// Signature schemes usable with the `ECDHE_RSA` suites.
///
/// Note that these are only used to *verify* a peer's handshake signature (and
/// to advertise what we accept). This provider cannot produce RSA signatures,
/// so a server using one of these suites needs an ECDSA or Ed25519 key.
static RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

macro_rules! tls12_suite {
    ($name:ident, $suite:ident, $hash:ident, $hmac:ident, $sign:expr, $aead:expr, $limit:expr) => {
        #[doc = concat!("The TLS1.2 suite `", stringify!($suite), "`.")]
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$suite,
                hash_provider: &hash::$hash,
                confidentiality_limit: $limit,
            },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: $sign,
            aead_alg: &Aead($aead),
            prf_provider: &PrfUsingHmac(&hmac::$hmac),
        });
    };
}

tls12_suite!(
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    Sha256,
    HmacSha256,
    ECDSA_SCHEMES,
    aead::Algorithm::Aes128Gcm,
    1 << 24
);
tls12_suite!(
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    Sha384,
    HmacSha384,
    ECDSA_SCHEMES,
    aead::Algorithm::Aes256Gcm,
    1 << 24
);
tls12_suite!(
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    Sha256,
    HmacSha256,
    ECDSA_SCHEMES,
    aead::Algorithm::ChaCha20Poly1305,
    u64::MAX
);
tls12_suite!(
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    Sha256,
    HmacSha256,
    RSA_SCHEMES,
    aead::Algorithm::Aes128Gcm,
    1 << 24
);
tls12_suite!(
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    Sha384,
    HmacSha384,
    RSA_SCHEMES,
    aead::Algorithm::Aes256Gcm,
    1 << 24
);
tls12_suite!(
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    Sha256,
    HmacSha256,
    RSA_SCHEMES,
    aead::Algorithm::ChaCha20Poly1305,
    u64::MAX
);

/// GCM in TLS1.2 sends an 8-byte explicit nonce in front of each record
/// (RFC 5288), leaving 4 bytes of the nonce fixed by the key block.
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const GCM_FIXED_IV_LEN: usize = NONCE_LEN - GCM_EXPLICIT_NONCE_LEN;

/// `TLSPlaintext.length` must not exceed 2^14 (RFC 5246 section 6.2.1).
///
/// rustls keeps its own copy of this internally; it is repeated here because
/// checking it is the record layer's job.
const MAX_FRAGMENT_LEN: usize = 16384;

struct Aead(aead::Algorithm);

impl Tls12AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        let key = aead::Key::new(self.0, key.as_ref());
        match self.0 {
            aead::Algorithm::ChaCha20Poly1305 => Box::new(ChaChaEncrypter {
                key,
                iv: Iv::copy(iv),
            }),
            _ => Box::new(GcmEncrypter {
                key,
                iv: gcm_iv(iv, explicit),
            }),
        }
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let key = aead::Key::new(self.0, key.as_ref());
        match self.0 {
            aead::Algorithm::ChaCha20Poly1305 => Box::new(ChaChaDecrypter {
                key,
                iv: Iv::copy(iv),
            }),
            _ => {
                let mut salt = [0u8; GCM_FIXED_IV_LEN];
                salt.copy_from_slice(iv);
                Box::new(GcmDecrypter { key, salt })
            }
        }
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        match self.0 {
            aead::Algorithm::ChaCha20Poly1305 => KeyBlockShape {
                enc_key_len: 32,
                fixed_iv_len: NONCE_LEN,
                explicit_nonce_len: 0,
            },
            alg => KeyBlockShape {
                enc_key_len: alg.key_len(),
                fixed_iv_len: GCM_FIXED_IV_LEN,
                explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
            },
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.0 {
            aead::Algorithm::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm {
                key,
                iv: gcm_iv(iv, explicit),
            },
            aead::Algorithm::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm {
                key,
                iv: gcm_iv(iv, explicit),
            },
            aead::Algorithm::ChaCha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 {
                key,
                iv: Iv::copy(iv),
            },
        })
    }
}

/// Build the GCM nonce base from the key block's fixed part and the explicit
/// part.
///
/// RFC 5288 leaves the construction of the explicit part to the
/// implementation; like rustls' own providers we treat it as a starting point
/// to be XORed with the sequence number, which is exactly the TLS1.3 and
/// ChaCha20-Poly1305 construction.
fn gcm_iv(fixed: &[u8], explicit: &[u8]) -> Iv {
    debug_assert_eq!(fixed.len(), GCM_FIXED_IV_LEN);
    debug_assert_eq!(explicit.len(), GCM_EXPLICIT_NONCE_LEN);

    let mut iv = [0u8; NONCE_LEN];
    iv[..GCM_FIXED_IV_LEN].copy_from_slice(fixed);
    iv[GCM_FIXED_IV_LEN..].copy_from_slice(explicit);
    Iv::new(iv)
}

struct GcmEncrypter {
    key: aead::Key,
    iv: Iv,
}

impl MessageEncrypter for GcmEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        payload.extend_from_slice(&nonce[GCM_FIXED_IV_LEN..]);
        payload.extend_from_chunks(&msg.payload);

        let tag = self.key.seal(
            &nonce,
            &aad,
            &mut payload.as_mut()[GCM_EXPLICIT_NONCE_LEN..],
        );
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_EXPLICIT_NONCE_LEN + TAG_LEN
    }
}

struct GcmDecrypter {
    key: aead::Key,
    salt: [u8; GCM_FIXED_IV_LEN],
}

impl MessageDecrypter for GcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let Some(body_len) = payload.len().checked_sub(GCM_EXPLICIT_NONCE_LEN + TAG_LEN) else {
            return Err(Error::DecryptError);
        };

        let mut nonce = [0u8; NONCE_LEN];
        nonce[..GCM_FIXED_IV_LEN].copy_from_slice(&self.salt);
        nonce[GCM_FIXED_IV_LEN..].copy_from_slice(&payload[..GCM_EXPLICIT_NONCE_LEN]);

        let aad = make_tls12_aad(seq, msg.typ, msg.version, body_len);

        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&payload[GCM_EXPLICIT_NONCE_LEN + body_len..]);

        if !self.key.open(
            &nonce,
            &aad,
            &mut payload[GCM_EXPLICIT_NONCE_LEN..GCM_EXPLICIT_NONCE_LEN + body_len],
            &tag,
        ) {
            return Err(Error::DecryptError);
        }

        if body_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        // Drop the explicit nonce prefix, keeping only the plaintext.
        payload.copy_within(GCM_EXPLICIT_NONCE_LEN..GCM_EXPLICIT_NONCE_LEN + body_len, 0);
        payload.truncate(body_len);

        Ok(msg.into_plain_message())
    }
}

struct ChaChaEncrypter {
    key: aead::Key,
    iv: Iv,
}

impl MessageEncrypter for ChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        payload.extend_from_chunks(&msg.payload);
        let tag = self.key.seal(&nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

struct ChaChaDecrypter {
    key: aead::Key,
    iv: Iv,
}

impl MessageDecrypter for ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let Some(body_len) = payload.len().checked_sub(TAG_LEN) else {
            return Err(Error::DecryptError);
        };

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, body_len);

        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&payload[body_len..]);

        if !self.key.open(&nonce, &aad, &mut payload[..body_len], &tag) {
            return Err(Error::DecryptError);
        }

        if body_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        payload.truncate(body_len);
        Ok(msg.into_plain_message())
    }
}
