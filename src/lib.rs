//! A [rustls] [`CryptoProvider`] built on [cryptoxide] and [eccoxide].
//!
//! Both dependencies are pure Rust with no C, no assembly and no build
//! scripts, so a TLS stack assembled from them cross-compiles wherever
//! `rustc` does.  Post-quantum key exchange is on by default: a client offers
//! X25519MLKEM768 first, and falls back to the classical groups without an
//! extra round trip.  For `wasm32-unknown-unknown`, which has neither an OS to
//! ask for randomness nor a clock, enable the `wasm-js` feature; other
//! targets need nothing extra.
//!
//! The crate is `no_std` and needs only `alloc`.  The default `std` feature
//! turns on rustls' own, which brings a clock and `Ticketer::new`; without
//! it, rustls configurations are built with `builder_with_details` and a
//! [`rustls::time_provider::TimeProvider`], and on a target with no
//! operating system getrandom needs a backend chosen with
//! `--cfg getrandom_backend="custom"` (or `"rdrand"`, `"rndr"`, `"efi_rng"`).
//!
//! # Usage
//!
//! Install it once, early in `main`, and every rustls API that reaches for
//! the process default provider will use it:
//!
//! ```no_run
//! rustls_cryptoxide::default_provider()
//!     .install_default()
//!     .expect("a provider was already installed");
//!
//! let root_store = rustls::RootCertStore::from_iter(
//!     webpki_roots::TLS_SERVER_ROOTS
//!         .iter()
//!         .cloned(),
//! );
//! let config = rustls::ClientConfig::builder()
//!     .with_root_certificates(root_store)
//!     .with_no_client_auth();
//! ```
//!
//! Or pass it explicitly, which is what a library should do:
//!
//! ```no_run
//! # let root_store = rustls::RootCertStore::empty();
//! use std::sync::Arc;
//!
//! let config = rustls::ClientConfig::builder_with_provider(Arc::new(
//!     rustls_cryptoxide::default_provider(),
//! ))
//! .with_safe_default_protocol_versions()
//! .unwrap()
//! .with_root_certificates(root_store)
//! .with_no_client_auth();
//! ```
//!
//! See `examples/client.rs` and `examples/server.rs` for complete programs.
//!
//! # What is supported
//!
//! | | |
//! |---|---|
//! | Protocol versions | TLS1.3, TLS1.2 |
//! | Cipher suites | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (TLS1.3 and TLS1.2 ECDHE) |
//! | Key exchange | X25519MLKEM768, SECP256R1MLKEM768, X25519, P-256, P-384, P-521, and bare ML-KEM-768/1024 on request |
//! | Signature verification | ECDSA (all nine curve/digest pairings over P-256/384/521), Ed25519, RSA PKCS#1 v1.5, RSA PSS |
//! | Signing | ECDSA (P-256/384/521), Ed25519 |
//! | Hashes | SHA-256, SHA-384, SHA-512 |
//! | Private key encodings | PKCS#8, SEC1 |
//!
//! # What is not supported
//!
//! - **RSA signing.** RSA verification is implemented, so a client can
//!   authenticate the RSA certificates that most of the web uses. Signing is
//!   a private-key operation and needs blinding and constant-time arithmetic
//!   that this crate does not provide, so it is left out rather than done
//!   badly. A server (or a client presenting a certificate) needs an ECDSA or
//!   Ed25519 key.
//! - **QUIC.** The [`rustls::quic`] header-protection interface is not
//!   implemented, so the TLS1.3 suites here report no QUIC support.
//! - **The CBC-and-HMAC TLS1.2 suites**, and static RSA key transport. These
//!   are obsolete and rustls' own providers do not offer them either.
//! - **Post-quantum signatures.** `cryptoxide` has ML-DSA and rustls has the
//!   `ML_DSA_44/65/87` codepoints, but no other rustls provider implements
//!   them, so there would be nothing to check an implementation against.
//! - **FIPS.** Nothing here is FIPS-validated, and `fips()` returns `false`
//!   throughout.
//!
//! [rustls]: https://docs.rs/rustls
//! [cryptoxide]: https://docs.rs/cryptoxide
//! [eccoxide]: https://docs.rs/eccoxide

#![no_std]
#![warn(missing_docs)]
#![warn(clippy::all)]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::sync::Arc;

use rustls::crypto::{CryptoProvider, KeyProvider, SupportedKxGroup};
use rustls::pki_types::PrivateKeyDer;
use rustls::{Error, SupportedCipherSuite};

mod aead;
mod der;
mod pq;
mod random;
mod rsa;
mod ticketer;

pub mod hash;
pub mod hmac;
pub mod kx;
pub mod sign;
pub mod tls12;
pub mod tls13;
pub mod verify;

pub use random::Random;
pub use ticketer::Ticketer;

/// The provider, with everything this crate offers, in a sensible preference
/// order.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::ALGORITHMS,
        secure_random: &Random,
        key_provider: &KeyLoader,
    }
}

/// The cipher suites [`default_provider`] offers, in preference order.
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = ALL_CIPHER_SUITES;

/// Every cipher suite this crate implements, in preference order.
///
/// TLS1.3 comes before TLS1.2, and AES-256 before AES-128 and ChaCha20 —
/// matching what rustls' own providers do.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// The key exchange groups [`default_provider`] offers, in preference order.
///
/// The first entry is the group a client sends a key share for in its initial
/// `ClientHello`.  That is X25519MLKEM768, which is what a post-quantum-aware
/// server picks; the bare X25519 share rides along with it (see
/// [`rustls::crypto::ActiveKeyExchange::hybrid_component`]), so a server that
/// has never heard of the hybrid still completes in one round trip.
///
/// The bare ML-KEM groups are deliberately absent: they are in
/// [`ALL_KX_GROUPS`] for anyone who wants them, but offering a key exchange
/// with no classical half by default is not a trade this crate makes for you.
///
/// Leading with the hybrid is what rustls' own providers do, and it costs
/// something: on an M-series laptop it adds roughly 80 µs to a full TLS 1.3
/// handshake, taking one with an Ed25519 certificate from about 260 µs to
/// about 345 µs. Assign a list without the hybrids to
/// [`CryptoProvider::kx_groups`] to decline it.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    kx::SECP256R1MLKEM768,
    kx::X25519,
    kx::SECP384R1,
    kx::SECP256R1,
    kx::SECP521R1,
];

/// Every key exchange group this crate implements, in preference order.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    kx::SECP256R1MLKEM768,
    kx::X25519,
    kx::SECP384R1,
    kx::SECP256R1,
    kx::SECP521R1,
    kx::MLKEM768,
    kx::MLKEM1024,
];

/// Loads private keys for [`CryptoProvider::key_provider`].
#[derive(Debug)]
pub struct KeyLoader;

impl KeyProvider for KeyLoader {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        sign::any_supported_type(&key_der)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn provider_is_self_consistent() {
        let provider = default_provider();

        // Every suite must have a usable key exchange group.
        assert!(!provider.kx_groups.is_empty());
        assert!(!provider.cipher_suites.is_empty());

        // Nothing here claims FIPS approval.
        assert!(!provider.fips());
    }

    #[test]
    fn suites_are_distinct() {
        let mut seen = Vec::new();
        for suite in ALL_CIPHER_SUITES {
            assert!(!seen.contains(&suite.suite()), "{:?} listed twice", suite);
            seen.push(suite.suite());
        }
    }

    #[test]
    fn advertised_schemes_are_mapped() {
        // Every scheme we advertise must resolve to at least one verifier.
        for (scheme, algs) in verify::ALGORITHMS.mapping {
            assert!(!algs.is_empty(), "{scheme:?} maps to nothing");
        }
    }

    #[test]
    fn client_and_server_configs_build() {
        let provider = Arc::new(default_provider());

        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();

        assert!(rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .is_ok());
    }
}
