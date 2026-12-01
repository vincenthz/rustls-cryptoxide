//! Signature verification, as used for certificate chains and for handshake
//! signatures.
//!
//! ECDSA and Ed25519 come from `eccoxide`, and RSA from this crate's own
//! `rsa` module.

use core::fmt;

use eccoxide::protocol::{ecdsa, ed25519};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::SignatureScheme;

use crate::der;
use crate::rsa;

/// Every algorithm this provider can verify with, and the mapping from TLS
/// [`SignatureScheme`]s to them.
///
/// The order of `mapping` is the order in which the schemes are advertised to
/// the peer, most preferred first.
pub static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &EcdsaP256Sha256,
        &EcdsaP256Sha384,
        &EcdsaP256Sha512,
        &EcdsaP384Sha256,
        &EcdsaP384Sha384,
        &EcdsaP384Sha512,
        &EcdsaP521Sha256,
        &EcdsaP521Sha384,
        &EcdsaP521Sha512,
        &Ed25519,
        &PSS_SHA256,
        &PSS_SHA384,
        &PSS_SHA512,
        &PKCS1_SHA256,
        &PKCS1_SHA384,
        &PKCS1_SHA512,
        &PKCS1_SHA256_ABSENT_PARAMS,
        &PKCS1_SHA384_ABSENT_PARAMS,
        &PKCS1_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        // In TLS1.3 the scheme fixes the curve; in TLS1.2 it does not, so
        // every curve with a matching digest has to be offered, and they are
        // tried in order.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&EcdsaP384Sha384, &EcdsaP256Sha384, &EcdsaP521Sha384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&EcdsaP256Sha256, &EcdsaP384Sha256, &EcdsaP521Sha256],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[&EcdsaP521Sha512, &EcdsaP384Sha512, &EcdsaP256Sha512],
        ),
        (SignatureScheme::ED25519, &[&Ed25519]),
        (SignatureScheme::RSA_PSS_SHA512, &[&PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&PKCS1_SHA256]),
    ],
};

// -------------------------------------------------------------------------
// ECDSA
// -------------------------------------------------------------------------

macro_rules! ecdsa_alg {
    ($impl_name:ident, $name:ident, $doc:expr, $points:path, $curve:ident, $ops:ident,
     $pk_id:expr, $sig_id:expr) => {
        #[doc = $doc]
        pub static $name: &dyn SignatureVerificationAlgorithm = &$impl_name;

        struct $impl_name;

        impl SignatureVerificationAlgorithm for $impl_name {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                $pk_id
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $sig_id
            }

            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                use eccoxide::curve::sec2::$curve::{Point, Scalar};

                use $points as points;

                // `decode_point` also checks that the point is on the curve.
                let public = points::decode_point(public_key).ok_or(InvalidSignature)?;

                // `Sig-Value` is DER with `r` and `s` as minimally-encoded
                // integers; `from_slice_be` then rejects any value at or
                // above the group order, and `from_scalars` rejects zeroes.
                let (r, s) = der::decode_ecdsa_signature(signature, Scalar::SIZE_BYTES)
                    .ok_or(InvalidSignature)?;
                let r = Scalar::from_slice_be(&r).ok_or(InvalidSignature)?;
                let s = Scalar::from_slice_be(&s).ok_or(InvalidSignature)?;
                let signature = ecdsa::Signature::from_scalars(r, s).ok_or(InvalidSignature)?;

                match ecdsa::verify::<ecdsa::$ops>(&Point::from(&public), message, &signature) {
                    true => Ok(()),
                    false => Err(InvalidSignature),
                }
            }
        }

        impl fmt::Debug for $impl_name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " (eccoxide)"))
            }
        }
    };
}

ecdsa_alg!(
    EcdsaP256Sha256,
    ECDSA_P256_SHA256,
    "ECDSA on P-256 with SHA-256.",
    crate::kx::p256,
    p256r1,
    P256R1_Sha256,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA256
);
// The remaining curve/digest pairings.  Certificate chains do mix them —
// a P-256 key signed with SHA-512 is a thing that occurs on the public web —
// and in TLS1.2 the `SignatureScheme` names a digest without pinning the
// curve, so all nine combinations are provided.
ecdsa_alg!(
    EcdsaP256Sha384,
    ECDSA_P256_SHA384,
    "ECDSA on P-256 with SHA-384.",
    crate::kx::p256,
    p256r1,
    P256R1_Sha384,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA384
);
ecdsa_alg!(
    EcdsaP256Sha512,
    ECDSA_P256_SHA512,
    "ECDSA on P-256 with SHA-512.",
    crate::kx::p256,
    p256r1,
    P256R1_Sha512,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA512
);
ecdsa_alg!(
    EcdsaP384Sha256,
    ECDSA_P384_SHA256,
    "ECDSA on P-384 with SHA-256.",
    crate::kx::p384,
    p384r1,
    P384R1_Sha256,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA256
);
ecdsa_alg!(
    EcdsaP384Sha384,
    ECDSA_P384_SHA384,
    "ECDSA on P-384 with SHA-384.",
    crate::kx::p384,
    p384r1,
    P384R1_Sha384,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA384
);
ecdsa_alg!(
    EcdsaP384Sha512,
    ECDSA_P384_SHA512,
    "ECDSA on P-384 with SHA-512.",
    crate::kx::p384,
    p384r1,
    P384R1_Sha512,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA512
);
ecdsa_alg!(
    EcdsaP521Sha256,
    ECDSA_P521_SHA256,
    "ECDSA on P-521 with SHA-256.",
    crate::kx::p521,
    p521r1,
    P521R1_Sha256,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA256
);
ecdsa_alg!(
    EcdsaP521Sha384,
    ECDSA_P521_SHA384,
    "ECDSA on P-521 with SHA-384.",
    crate::kx::p521,
    p521r1,
    P521R1_Sha384,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA384
);
ecdsa_alg!(
    EcdsaP521Sha512,
    ECDSA_P521_SHA512,
    "ECDSA on P-521 with SHA-512.",
    crate::kx::p521,
    p521r1,
    P521R1_Sha512,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA512
);

// -------------------------------------------------------------------------
// Ed25519
// -------------------------------------------------------------------------

/// Ed25519, as specified for X.509 by RFC 8410.
pub static ED25519: &dyn SignatureVerificationAlgorithm = &Ed25519;

struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let public_key = <[u8; 32]>::try_from(public_key).map_err(|_| InvalidSignature)?;
        let signature = <[u8; 64]>::try_from(signature).map_err(|_| InvalidSignature)?;

        let public_key = ed25519::PublicKey::from_bytes(public_key);
        let signature = ed25519::Signature::from_bytes(signature);
        match public_key.verify(message, &signature) {
            true => Ok(()),
            false => Err(InvalidSignature),
        }
    }
}

impl fmt::Debug for Ed25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ED25519 (eccoxide)")
    }
}

// -------------------------------------------------------------------------
// RSA
// -------------------------------------------------------------------------

/// RFC 4055 says the parameters of the `sha*WithRSAEncryption` algorithm
/// identifiers "MUST be NULL", but that implementations "MUST accept the
/// parameters being absent as well as present". These are the absent forms:
/// the OID alone, with no parameters at all.
const PKCS1_SHA256_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
const PKCS1_SHA384_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
const PKCS1_SHA512_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

#[derive(Clone, Copy)]
enum Padding {
    Pkcs1,
    Pss,
}

struct RsaAlgorithm {
    padding: Padding,
    hash: rsa::Hash,
    signature_alg_id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for RsaAlgorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = rsa::PublicKey::from_der(public_key).ok_or(InvalidSignature)?;

        let ok = match self.padding {
            Padding::Pkcs1 => key.verify_pkcs1(self.hash, message, signature),
            Padding::Pss => key.verify_pss(self.hash, message, signature),
        };

        match ok {
            true => Ok(()),
            false => Err(InvalidSignature),
        }
    }
}

impl fmt::Debug for RsaAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let padding = match self.padding {
            Padding::Pkcs1 => "RSA_PKCS1",
            Padding::Pss => "RSA_PSS",
        };
        write!(f, "{padding}_{:?} (cryptoxide)", self.hash)
    }
}

macro_rules! rsa_alg {
    ($impl_name:ident, $name:ident, $doc:expr, $padding:expr, $hash:expr, $sig_id:expr) => {
        static $impl_name: RsaAlgorithm = RsaAlgorithm {
            padding: $padding,
            hash: $hash,
            signature_alg_id: $sig_id,
        };

        #[doc = $doc]
        pub static $name: &dyn SignatureVerificationAlgorithm = &$impl_name;
    };
}

rsa_alg!(
    PKCS1_SHA256,
    RSA_PKCS1_SHA256,
    "RSASSA-PKCS1-v1_5 with SHA-256, for 2048..=8192-bit keys.",
    Padding::Pkcs1,
    rsa::Hash::Sha256,
    alg_id::RSA_PKCS1_SHA256
);
rsa_alg!(
    PKCS1_SHA384,
    RSA_PKCS1_SHA384,
    "RSASSA-PKCS1-v1_5 with SHA-384, for 2048..=8192-bit keys.",
    Padding::Pkcs1,
    rsa::Hash::Sha384,
    alg_id::RSA_PKCS1_SHA384
);
rsa_alg!(
    PKCS1_SHA512,
    RSA_PKCS1_SHA512,
    "RSASSA-PKCS1-v1_5 with SHA-512, for 2048..=8192-bit keys.",
    Padding::Pkcs1,
    rsa::Hash::Sha512,
    alg_id::RSA_PKCS1_SHA512
);
rsa_alg!(
    PKCS1_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_SHA256_ABSENT_PARAMS,
    "As [`RSA_PKCS1_SHA256`], for signatures whose algorithm identifier omits \
     the required NULL parameters.",
    Padding::Pkcs1,
    rsa::Hash::Sha256,
    PKCS1_SHA256_ABSENT_PARAMS_ID
);
rsa_alg!(
    PKCS1_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_SHA384_ABSENT_PARAMS,
    "As [`RSA_PKCS1_SHA384`], for signatures whose algorithm identifier omits \
     the required NULL parameters.",
    Padding::Pkcs1,
    rsa::Hash::Sha384,
    PKCS1_SHA384_ABSENT_PARAMS_ID
);
rsa_alg!(
    PKCS1_SHA512_ABSENT_PARAMS,
    RSA_PKCS1_SHA512_ABSENT_PARAMS,
    "As [`RSA_PKCS1_SHA512`], for signatures whose algorithm identifier omits \
     the required NULL parameters.",
    Padding::Pkcs1,
    rsa::Hash::Sha512,
    PKCS1_SHA512_ABSENT_PARAMS_ID
);
rsa_alg!(
    PSS_SHA256,
    RSA_PSS_SHA256,
    "RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt, for keys of \
     type rsaEncryption (RFC 4055 section 1.2).",
    Padding::Pss,
    rsa::Hash::Sha256,
    alg_id::RSA_PSS_SHA256
);
rsa_alg!(
    PSS_SHA384,
    RSA_PSS_SHA384,
    "RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt, for keys of \
     type rsaEncryption (RFC 4055 section 1.2).",
    Padding::Pss,
    rsa::Hash::Sha384,
    alg_id::RSA_PSS_SHA384
);
rsa_alg!(
    PSS_SHA512,
    RSA_PSS_SHA512,
    "RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt, for keys of \
     type rsaEncryption (RFC 4055 section 1.2).",
    Padding::Pss,
    rsa::Hash::Sha512,
    alg_id::RSA_PSS_SHA512
);
