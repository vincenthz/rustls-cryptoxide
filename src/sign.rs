//! Loading private keys, and signing with them.
//!
//! ECDSA (P-256, P-384, P-521) and Ed25519 both come from `eccoxide`. RSA signing is **not** supported: verification is, but
//! signing is a private-key operation that needs blinding and constant-time
//! arithmetic this crate does not provide. A server or a client certificate
//! used with this provider therefore needs an ECDSA or Ed25519 key.
//!
//! Both PKCS#8 (`-----BEGIN PRIVATE KEY-----`) and SEC1
//! (`-----BEGIN EC PRIVATE KEY-----`) encodings are accepted.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use eccoxide::protocol::ed25519;
use rustls::pki_types::{alg_id, PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{public_key_to_spki, Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

use crate::der;

/// OID contents (no tag, no length) of the algorithms recognised here.
mod oid {
    /// `id-ecPublicKey`, 1.2.840.10045.2.1
    pub(super) const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// `secp256r1`, 1.2.840.10045.3.1.7
    pub(super) const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// `secp384r1`, 1.3.132.0.34
    pub(super) const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    /// `secp521r1`, 1.3.132.0.35
    pub(super) const SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    /// `id-Ed25519`, 1.3.101.112
    pub(super) const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
}

/// Load any private key this provider can sign with.
///
/// This is what [`crate::KeyProvider`] calls, and thus what backs
/// `ConfigBuilder::with_single_cert` and friends.
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    if let Some(key) = ecdsa_from_der(der) {
        return Ok(key);
    }
    if let Some(key) = ed25519_from_der(der) {
        return Ok(key);
    }

    Err(Error::General(
        "not a supported private key: expected an ECDSA (P-256/P-384/P-521) \
         or Ed25519 key in PKCS#8 or SEC1 form (this provider cannot sign \
         with RSA keys)"
            .into(),
    ))
}

// -------------------------------------------------------------------------
// Key parsing
// -------------------------------------------------------------------------

/// The private scalar and the named curve extracted from a key encoding.
struct EcKeyMaterial<'a> {
    curve_oid: &'a [u8],
    private_key: &'a [u8],
}

/// Parse `PrivateKeyInfo` (RFC 5958), returning the algorithm OID, the
/// algorithm parameters still encoded (empty when absent), and the
/// `privateKey` octets.
fn parse_pkcs8(input: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut pki = der::Reader::nested(input, der::SEQUENCE)?;

    // v1 is 0; v2 (1) adds an optional public key and is compatible here.
    let version = pki.read_unsigned_integer()?;
    if version != [0x00] && version != [0x01] {
        return None;
    }

    let mut alg = der::Reader::new(pki.read(der::SEQUENCE)?);
    let alg_oid = alg.read(der::OID)?;
    let params = alg.rest();

    let private_key = pki.read(der::OCTET_STRING)?;

    // `attributes [0]` and `publicKey [1]` may follow; both are ignored.
    Some((alg_oid, params, private_key))
}

/// Parse `ECPrivateKey` (RFC 5915 / SEC1), which is both the SEC1 encoding
/// and what an EC PKCS#8 wraps.
fn parse_sec1<'a>(input: &'a [u8], curve_hint: Option<&'a [u8]>) -> Option<EcKeyMaterial<'a>> {
    let mut ec = der::Reader::nested(input, der::SEQUENCE)?;

    if ec.read_unsigned_integer()? != [0x01] {
        return None;
    }
    let private_key = ec.read(der::OCTET_STRING)?;

    // `parameters [0]` holds the named curve, and is optional only when the
    // curve is already known from an enclosing PKCS#8 AlgorithmIdentifier.
    let mut curve_oid = curve_hint;
    if ec.peek_tag() == Some(der::CONTEXT_0) {
        let mut params = der::Reader::new(ec.read(der::CONTEXT_0)?);
        let oid = params.read(der::OID)?;
        params.end()?;

        // If both say something, they have to agree.
        if curve_oid.is_some_and(|hint| hint != oid) {
            return None;
        }
        curve_oid = Some(oid);
    }

    // `publicKey [1]` may follow; the public key is recomputed from the
    // private scalar instead of trusting it.
    Some(EcKeyMaterial {
        curve_oid: curve_oid?,
        private_key,
    })
}

fn ecdsa_from_der(der_key: &PrivateKeyDer<'_>) -> Option<Arc<dyn SigningKey>> {
    let material = match der_key {
        PrivateKeyDer::Sec1(sec1) => parse_sec1(sec1.secret_sec1_der(), None)?,
        PrivateKeyDer::Pkcs8(pkcs8) => {
            let (alg_oid, params, private_key) = parse_pkcs8(pkcs8.secret_pkcs8_der())?;
            if alg_oid != oid::EC_PUBLIC_KEY {
                return None;
            }
            // The parameters are `ECParameters`, here always a named curve.
            let mut params = der::Reader::new(params);
            let curve_oid = params.read(der::OID)?;
            params.end()?;

            parse_sec1(private_key, Some(curve_oid))?
        }
        _ => return None,
    };

    match material.curve_oid {
        oid::SECP256R1 => p256::SigningKeyImpl::new(material.private_key),
        oid::SECP384R1 => p384::SigningKeyImpl::new(material.private_key),
        oid::SECP521R1 => p521::SigningKeyImpl::new(material.private_key),
        _ => None,
    }
}

fn ed25519_from_der(der_key: &PrivateKeyDer<'_>) -> Option<Arc<dyn SigningKey>> {
    let PrivateKeyDer::Pkcs8(pkcs8) = der_key else {
        return None;
    };

    let (alg_oid, params, private_key) = parse_pkcs8(pkcs8.secret_pkcs8_der())?;
    if alg_oid != oid::ED25519 || !params.is_empty() {
        return None;
    }

    // RFC 8410: the privateKey octets are themselves a `CurvePrivateKey`,
    // i.e. an OCTET STRING wrapping the 32 seed bytes.
    let mut inner = der::Reader::new(private_key);
    let seed = inner.read(der::OCTET_STRING)?;
    inner.end()?;

    let seed = <[u8; 32]>::try_from(seed).ok()?;
    let keypair = ed25519::Keypair::from_seed(seed);

    Some(Arc::new(Ed25519SigningKey {
        keypair: Arc::new(keypair),
    }))
}

// -------------------------------------------------------------------------
// Ed25519
// -------------------------------------------------------------------------

/// The keypair caches the expanded secret and the public key, so it is shared
/// with each [`Ed25519Signer`] rather than copied into it.
struct Ed25519SigningKey {
    keypair: Arc<ed25519::Keypair>,
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(Ed25519Signer {
                keypair: self.keypair.clone(),
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            &alg_id::ED25519,
            self.keypair.public().to_bytes(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey").finish_non_exhaustive()
    }
}

struct Ed25519Signer {
    keypair: Arc<ed25519::Keypair>,
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.keypair.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer").finish_non_exhaustive()
    }
}

// -------------------------------------------------------------------------
// ECDSA
// -------------------------------------------------------------------------

/// One module per curve, for the same reason as in [`crate::kx`]: `eccoxide`
/// types are concrete per curve.
macro_rules! ecdsa_signing_key {
    ($modname:ident, $curve:ident, $ops:ident, $scheme:ident, $spki_alg:ident) => {
        mod $modname {
            use alloc::boxed::Box;
            use alloc::sync::Arc;
            use alloc::vec::Vec;
            use core::fmt;

            use eccoxide::curve::sec2::$curve::{Point, Scalar};
            use eccoxide::protocol::ecdsa;
            use rustls::pki_types::{alg_id, SubjectPublicKeyInfoDer};
            use rustls::sign::{public_key_to_spki, Signer, SigningKey};
            use rustls::{Error, SignatureAlgorithm, SignatureScheme};

            use crate::der;
            use crate::kx::$modname as points;

            const SCHEME: SignatureScheme = SignatureScheme::$scheme;

            pub(super) struct SigningKeyImpl {
                secret: Arc<Scalar>,
                public: [u8; points::POINT_LEN],
            }

            impl SigningKeyImpl {
                /// Build from the big-endian private scalar, as found in the
                /// `privateKey` octets of an `ECPrivateKey`.
                ///
                /// Returns the erased trait object the caller needs, not a
                /// `Self`: there is no use for the concrete type.
                #[allow(clippy::new_ret_no_self)]
                pub(super) fn new(private_key: &[u8]) -> Option<Arc<dyn SigningKey>> {
                    // SEC1 mandates a fixed width, but shorter encodings are
                    // seen in the wild, so left-pad rather than reject.
                    let offset = Scalar::SIZE_BYTES.checked_sub(private_key.len())?;
                    let mut buf = [0u8; Scalar::SIZE_BYTES];
                    buf[offset..].copy_from_slice(private_key);

                    let secret = Scalar::from_slice_be(&buf)?;
                    let public = Point::mul_base(&secret).to_affine()?;

                    Some(Arc::new(Self {
                        secret: Arc::new(secret),
                        public: points::encode_point(&public),
                    }))
                }
            }

            impl SigningKey for SigningKeyImpl {
                fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                    offered.contains(&SCHEME).then(|| {
                        Box::new(SignerImpl {
                            secret: self.secret.clone(),
                        }) as Box<dyn Signer>
                    })
                }

                fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                    Some(public_key_to_spki(&alg_id::$spki_alg, self.public))
                }

                fn algorithm(&self) -> SignatureAlgorithm {
                    SignatureAlgorithm::ECDSA
                }
            }

            impl fmt::Debug for SigningKeyImpl {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct("EcdsaSigningKey")
                        .field("scheme", &SCHEME)
                        .finish()
                }
            }

            struct SignerImpl {
                secret: Arc<Scalar>,
            }

            impl Signer for SignerImpl {
                fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
                    // ECDSA needs a fresh, uniformly random, secret nonce for
                    // every signature.  Signing fails for the negligibly rare
                    // nonces that produce a zero component, so retry.
                    for _ in 0..8 {
                        let nonce = points::random_scalar()?;
                        let Some(signature) =
                            ecdsa::sign::<ecdsa::$ops>(&self.secret, &nonce, message).into_option()
                        else {
                            continue;
                        };

                        return Ok(der::encode_ecdsa_signature(
                            &signature.r().to_bytes_be(),
                            &signature.s().to_bytes_be(),
                        ));
                    }

                    Err(Error::General("ECDSA signing failed".into()))
                }

                fn scheme(&self) -> SignatureScheme {
                    SCHEME
                }
            }

            impl fmt::Debug for SignerImpl {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct("EcdsaSigner")
                        .field("scheme", &SCHEME)
                        .finish()
                }
            }
        }
    };
}

ecdsa_signing_key!(
    p256,
    p256r1,
    P256R1_Sha256,
    ECDSA_NISTP256_SHA256,
    ECDSA_P256
);
ecdsa_signing_key!(
    p384,
    p384r1,
    P384R1_Sha384,
    ECDSA_NISTP384_SHA384,
    ECDSA_P384
);
ecdsa_signing_key!(
    p521,
    p521r1,
    P521R1_Sha512,
    ECDSA_NISTP521_SHA512,
    ECDSA_P521
);
