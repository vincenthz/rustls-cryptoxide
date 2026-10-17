//! The signature verifiers, against signatures produced by OpenSSL, and the
//! signers, against the verifiers.
//!
//! `tests/data/generate.sh` produces the vectors.

mod common;

use std::sync::Arc;

use common::{KeyType, DATA};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::{sign::SigningKey, SignatureScheme};
use rustls_cryptoxide::verify;

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DATA}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn message() -> Vec<u8> {
    read("message.bin")
}

/// The `subjectPublicKey` bit string is the tail of an SPKI encoding, and for
/// these key types it has a fixed length.
fn public_key_from_spki(stem: &str, len: usize) -> Vec<u8> {
    let spki = read(&format!("{stem}.spki.der"));
    spki[spki.len() - len..].to_vec()
}

// -------------------------------------------------------------------------
// RSA
// -------------------------------------------------------------------------

/// Every RSA scheme, at both modulus sizes, against OpenSSL's signatures.
#[test]
fn rsa_openssl_signatures() {
    let cases: &[(&str, &dyn SignatureVerificationAlgorithm)] = &[
        ("pkcs1-sha256", verify::RSA_PKCS1_SHA256),
        ("pkcs1-sha384", verify::RSA_PKCS1_SHA384),
        ("pkcs1-sha512", verify::RSA_PKCS1_SHA512),
        ("pss-sha256", verify::RSA_PSS_SHA256),
        ("pss-sha384", verify::RSA_PSS_SHA384),
        ("pss-sha512", verify::RSA_PSS_SHA512),
    ];

    for stem in ["rsa2048", "rsa4096"] {
        let public_key = read(&format!("{stem}.pubkey.der"));

        for (scheme, alg) in cases {
            let signature = read(&format!("{stem}.{scheme}.sig"));

            alg.verify_signature(&public_key, &message(), &signature)
                .unwrap_or_else(|_| panic!("{stem} {scheme} should have verified"));

            // The wrong message must not verify.
            assert!(
                alg.verify_signature(&public_key, b"a different message", &signature)
                    .is_err(),
                "{stem} {scheme} verified the wrong message"
            );

            // Nor a signature with any single bit flipped.
            for byte in [0usize, 1, signature.len() / 2, signature.len() - 1] {
                let mut tampered = signature.clone();
                tampered[byte] ^= 0x01;
                assert!(
                    alg.verify_signature(&public_key, &message(), &tampered)
                        .is_err(),
                    "{stem} {scheme} accepted a signature with byte {byte} flipped"
                );
            }

            // Nor one of the wrong length.
            assert!(alg
                .verify_signature(&public_key, &message(), &signature[1..])
                .is_err());
            let mut longer = signature.clone();
            longer.push(0);
            assert!(alg
                .verify_signature(&public_key, &message(), &longer)
                .is_err());
        }
    }
}

/// A signature valid under one padding scheme must not verify under the other,
/// nor under a different hash.
#[test]
fn rsa_schemes_do_not_cross_verify() {
    let public_key = read("rsa2048.pubkey.der");
    let pkcs1 = read("rsa2048.pkcs1-sha256.sig");
    let pss = read("rsa2048.pss-sha256.sig");

    assert!(verify::RSA_PSS_SHA256
        .verify_signature(&public_key, &message(), &pkcs1)
        .is_err());
    assert!(verify::RSA_PKCS1_SHA256
        .verify_signature(&public_key, &message(), &pss)
        .is_err());
    assert!(verify::RSA_PKCS1_SHA384
        .verify_signature(&public_key, &message(), &pkcs1)
        .is_err());
}

/// A signature is bound to its key.
#[test]
fn rsa_signatures_do_not_transfer_between_keys() {
    let signature = read("rsa2048.pkcs1-sha256.sig");
    let other_key = read("rsa4096.pubkey.der");

    assert!(verify::RSA_PKCS1_SHA256
        .verify_signature(&other_key, &message(), &signature)
        .is_err());
}

#[test]
fn rsa_rejects_malformed_public_keys() {
    let good = read("rsa2048.pubkey.der");
    let signature = read("rsa2048.pkcs1-sha256.sig");

    for bad in [
        &[][..],
        &[0x30, 0x00][..],
        &good[..good.len() - 1],
        &good[1..],
    ] {
        assert!(verify::RSA_PKCS1_SHA256
            .verify_signature(bad, &message(), &signature)
            .is_err());
    }
}

// -------------------------------------------------------------------------
// ECDSA and Ed25519
// -------------------------------------------------------------------------

#[test]
fn ecdsa_openssl_signatures() {
    let cases: &[(&str, usize, &str, &dyn SignatureVerificationAlgorithm)] = &[
        (
            "p256",
            65,
            "p256.ecdsa-sha256.sig",
            verify::ECDSA_P256_SHA256,
        ),
        (
            "p384",
            97,
            "p384.ecdsa-sha384.sig",
            verify::ECDSA_P384_SHA384,
        ),
        (
            "p521",
            133,
            "p521.ecdsa-sha512.sig",
            verify::ECDSA_P521_SHA512,
        ),
    ];

    for (stem, point_len, sig_file, alg) in cases {
        let public_key = public_key_from_spki(stem, *point_len);
        let signature = read(sig_file);

        alg.verify_signature(&public_key, &message(), &signature)
            .unwrap_or_else(|_| panic!("{stem} should have verified"));

        assert!(alg
            .verify_signature(&public_key, b"a different message", &signature)
            .is_err());

        // Flipping a byte of the DER breaks either the encoding or the maths.
        for byte in 0..signature.len() {
            let mut tampered = signature.clone();
            tampered[byte] ^= 0x01;
            assert!(
                alg.verify_signature(&public_key, &message(), &tampered)
                    .is_err(),
                "{stem} accepted a signature with byte {byte} flipped"
            );
        }

        // Trailing garbage after the SEQUENCE must be rejected, not ignored.
        let mut trailing = signature.clone();
        trailing.push(0x00);
        assert!(alg
            .verify_signature(&public_key, &message(), &trailing)
            .is_err());
    }
}

#[test]
fn ecdsa_curve_and_hash_must_match() {
    let p256_key = public_key_from_spki("p256", 65);
    let p384_key = public_key_from_spki("p384", 97);
    let p256_sig = read("p256.ecdsa-sha256.sig");

    // Right signature, wrong curve.
    assert!(verify::ECDSA_P384_SHA384
        .verify_signature(&p384_key, &message(), &p256_sig)
        .is_err());
    // Right curve, wrong hash.
    assert!(verify::ECDSA_P256_SHA384
        .verify_signature(&p256_key, &message(), &p256_sig)
        .is_err());
    // A P-256 point is not a P-384 point.
    assert!(verify::ECDSA_P384_SHA384
        .verify_signature(&p256_key, &message(), &p256_sig)
        .is_err());
}

#[test]
fn ed25519_openssl_signature() {
    let public_key = public_key_from_spki("ed25519", 32);
    let signature = read("ed25519.sig");

    verify::ED25519
        .verify_signature(&public_key, &message(), &signature)
        .unwrap();

    assert!(verify::ED25519
        .verify_signature(&public_key, b"a different message", &signature)
        .is_err());

    for byte in 0..signature.len() {
        let mut tampered = signature.clone();
        tampered[byte] ^= 0x01;
        assert!(verify::ED25519
            .verify_signature(&public_key, &message(), &tampered)
            .is_err());
    }

    // Wrong key and signature lengths must be rejected rather than panic.
    assert!(verify::ED25519
        .verify_signature(&public_key[1..], &message(), &signature)
        .is_err());
    assert!(verify::ED25519
        .verify_signature(&public_key, &message(), &signature[1..])
        .is_err());
}

// -------------------------------------------------------------------------
// Signing
// -------------------------------------------------------------------------

fn load(key_type: KeyType) -> Arc<dyn SigningKey> {
    rustls_cryptoxide::sign::any_supported_type(&key_type.key()).unwrap()
}

/// What this provider signs, it can verify.
#[test]
fn sign_then_verify() {
    let cases: &[(
        KeyType,
        SignatureScheme,
        &str,
        usize,
        &dyn SignatureVerificationAlgorithm,
    )] = &[
        (
            KeyType::P256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            "p256",
            65,
            verify::ECDSA_P256_SHA256,
        ),
        (
            KeyType::P384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            "p384",
            97,
            verify::ECDSA_P384_SHA384,
        ),
        (
            KeyType::P521,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            "p521",
            133,
            verify::ECDSA_P521_SHA512,
        ),
        (
            KeyType::Ed25519,
            SignatureScheme::ED25519,
            "ed25519",
            32,
            verify::ED25519,
        ),
    ];

    for (key_type, scheme, stem, point_len, alg) in cases {
        let key = load(*key_type);
        let public_key = public_key_from_spki(stem, *point_len);

        let signer = key
            .choose_scheme(&[*scheme])
            .unwrap_or_else(|| panic!("{key_type:?} would not sign with {scheme:?}"));
        assert_eq!(signer.scheme(), *scheme);

        // ECDSA is randomised, so sign more than once.
        for _ in 0..4 {
            let signature = signer.sign(&message()).unwrap();
            alg.verify_signature(&public_key, &message(), &signature)
                .unwrap_or_else(|_| panic!("{key_type:?} produced an unverifiable signature"));
            assert!(alg
                .verify_signature(&public_key, b"other", &signature)
                .is_err());
        }
    }
}

/// The public key a loaded signing key reports must be the one in the
/// certificate; rustls checks this itself via `CertifiedKey::keys_match`.
#[test]
fn public_key_matches_the_certificate() {
    for key_type in [
        KeyType::P256,
        KeyType::P384,
        KeyType::P521,
        KeyType::Ed25519,
    ] {
        rustls::sign::CertifiedKey::from_der(
            key_type.chain(),
            key_type.key(),
            &rustls_cryptoxide::default_provider(),
        )
        .unwrap_or_else(|e| panic!("{key_type:?}: {e}"))
        .keys_match()
        .unwrap_or_else(|e| panic!("{key_type:?}: {e}"));
    }
}

#[test]
fn a_key_only_offers_its_own_scheme() {
    let key = load(KeyType::P256);
    assert!(key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
        .is_none());
    assert!(key.choose_scheme(&[]).is_none());
    assert!(key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .is_none());
}

// -------------------------------------------------------------------------
// Key encodings
// -------------------------------------------------------------------------

#[test]
fn sec1_and_pkcs8_forms_of_one_key_agree() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;

    let pkcs8 = load(KeyType::P256);
    let sec1 = rustls_cryptoxide::sign::any_supported_type(
        &PrivateKeyDer::from_pem_file(format!("{DATA}/p256.sec1.key.pem")).unwrap(),
    )
    .unwrap();

    assert_eq!(pkcs8.public_key(), sec1.public_key());
    assert_eq!(pkcs8.algorithm(), sec1.algorithm());
}

#[test]
fn unsupported_and_malformed_keys_are_rejected() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;

    // RSA, in either encoding.
    for path in ["rsa2048.key.pem", "rsa2048.pkcs1.key.pem"] {
        let key = PrivateKeyDer::from_pem_file(format!("{DATA}/{path}")).unwrap();
        assert!(
            rustls_cryptoxide::sign::any_supported_type(&key).is_err(),
            "{path}"
        );
    }

    // Truncated, empty and garbage DER.
    let good = KeyType::P256.key();
    let der = good.secret_der();
    for bad in [&[][..], &der[..der.len() / 2], &[0xffu8; 40][..]] {
        let key = PrivateKeyDer::Pkcs8(bad.to_vec().into());
        assert!(rustls_cryptoxide::sign::any_supported_type(&key).is_err());
    }
}
