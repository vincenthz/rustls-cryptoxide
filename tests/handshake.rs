//! End-to-end handshakes with this provider on both ends, and against
//! rustls' *ring* provider on one end.

mod common;

use std::sync::Arc;

use common::KeyType;
use rustls::crypto::CryptoProvider;
use rustls::version::{TLS12, TLS13};
use rustls::{
    CipherSuite, ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig,
    SupportedCipherSuite,
};
use rustls_cryptoxide::default_provider;

/// The key types this provider can actually sign with.
const SIGNING_KEYS: &[KeyType] = &[
    KeyType::P256,
    KeyType::P384,
    KeyType::P521,
    KeyType::Ed25519,
];

fn client_config(
    provider: CryptoProvider,
    key_type: KeyType,
    version: &'static rustls::SupportedProtocolVersion,
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(key_type.root_store())
            .with_no_client_auth(),
    )
}

fn server_config(provider: CryptoProvider, key_type: KeyType) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(key_type.chain(), key_type.key())
            .unwrap(),
    )
}

#[test]
fn every_key_type_and_version() {
    for &key_type in SIGNING_KEYS {
        for version in [&TLS13, &TLS12] {
            let (suite, negotiated) = common::round_trip(
                client_config(default_provider(), key_type, version),
                server_config(default_provider(), key_type),
            )
            .unwrap_or_else(|e| panic!("{key_type:?} over {version:?} failed: {e}"));

            assert_eq!(negotiated, version.version);
            println!("{key_type:?} {negotiated:?} {suite:?}");
        }
    }
}

/// Force each cipher suite in turn, by offering only that one.
#[test]
fn every_cipher_suite() {
    for suite in rustls_cryptoxide::ALL_CIPHER_SUITES {
        let version = suite.version();

        // TLS1.2 pins the authentication algorithm in the suite, so pick a
        // key the suite can actually be used with.
        let key_type = match suite.suite() {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
                // No RSA signing here, so these suites cannot be exercised by
                // a server this provider drives.  They are covered by the
                // interop test below, with a *ring* server.
                continue;
            }
            _ => KeyType::P256,
        };

        let one_suite = CryptoProvider {
            cipher_suites: vec![*suite],
            ..default_provider()
        };

        let (negotiated_suite, negotiated_version) = common::round_trip(
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(one_suite))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(key_type.root_store())
                    .with_no_client_auth(),
            ),
            server_config(default_provider(), key_type),
        )
        .unwrap_or_else(|e| panic!("{:?} failed: {e}", suite.suite()));

        assert_eq!(negotiated_suite, suite.suite());
        assert_eq!(negotiated_version, version.version);
    }
}

/// Force each key exchange group in turn.
#[test]
fn every_kx_group() {
    for group in rustls_cryptoxide::ALL_KX_GROUPS {
        for version in [&TLS13, &TLS12] {
            // The ML-KEM groups and the hybrids over them exist only in
            // TLS1.3; offering one alone to a TLS1.2 handshake leaves the
            // client with nothing to send.
            if !group.usable_for_version(version.version) {
                continue;
            }

            let one_group = || CryptoProvider {
                kx_groups: vec![*group],
                ..default_provider()
            };

            let (negotiated, _) = common::negotiated_kx_group(
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(one_group()))
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_root_certificates(KeyType::P256.root_store())
                        .with_no_client_auth(),
                ),
                server_config(one_group(), KeyType::P256),
            )
            .unwrap_or_else(|e| panic!("{:?} over {version:?} failed: {e}", group.name()));

            assert_eq!(negotiated, group.name());
        }
    }
}

#[test]
fn client_authentication() {
    for &key_type in SIGNING_KEYS {
        for version in [&TLS13, &TLS12] {
            let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(key_type.root_store()),
                Arc::new(default_provider()),
            )
            .build()
            .unwrap();

            let server = Arc::new(
                ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_client_cert_verifier(client_verifier)
                    .with_single_cert(key_type.chain(), key_type.key())
                    .unwrap(),
            );

            let client = Arc::new(
                ClientConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(key_type.root_store())
                    .with_client_auth_cert(key_type.chain(), key_type.key())
                    .unwrap(),
            );

            common::round_trip(client, server)
                .unwrap_or_else(|e| panic!("{key_type:?} over {version:?} failed: {e}"));
        }
    }
}

// -------------------------------------------------------------------------
// Interoperability with rustls' *ring* provider
// -------------------------------------------------------------------------

/// This provider as the client, *ring* as the server.
///
/// This is the test that covers RSA verification against real certificates,
/// and the `ECDHE_RSA` TLS1.2 suites.
#[test]
fn ours_client_ring_server() {
    let key_types = [
        KeyType::P256,
        KeyType::P384,
        KeyType::Ed25519,
        KeyType::Rsa2048,
        KeyType::Rsa4096,
    ];

    for key_type in key_types {
        for version in [&TLS13, &TLS12] {
            let (suite, negotiated) = common::round_trip(
                client_config(default_provider(), key_type, version),
                server_config(rustls::crypto::ring::default_provider(), key_type),
            )
            .unwrap_or_else(|e| panic!("{key_type:?} over {version:?} failed: {e}"));

            assert_eq!(negotiated, version.version);
            println!("ours -> ring: {key_type:?} {negotiated:?} {suite:?}");
        }
    }
}

/// *ring* as the client, this provider as the server.
#[test]
fn ring_client_ours_server() {
    // *ring* has no P-521, so a P-521 server certificate is not something a
    // ring client can verify; that pairing is covered by `every_key_type_and_version`.
    let key_types = [KeyType::P256, KeyType::P384, KeyType::Ed25519];

    for key_type in key_types {
        for version in [&TLS13, &TLS12] {
            let (suite, negotiated) = common::round_trip(
                client_config(rustls::crypto::ring::default_provider(), key_type, version),
                server_config(default_provider(), key_type),
            )
            .unwrap_or_else(|e| panic!("{key_type:?} over {version:?} failed: {e}"));

            assert_eq!(negotiated, version.version);
            println!("ring -> ours: {key_type:?} {negotiated:?} {suite:?}");
        }
    }
}

/// Every suite, negotiated between the two providers in both directions.
///
/// A record-layer disagreement (nonce construction, additional data, tag
/// placement) would show up here and nowhere in the self-tests.
#[test]
fn interop_every_cipher_suite() {
    for suite in rustls_cryptoxide::ALL_CIPHER_SUITES {
        let key_type = match suite.suite() {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => KeyType::Rsa2048,
            _ => KeyType::P256,
        };

        // Ours as client with only this suite, ring as server.
        let ours = CryptoProvider {
            cipher_suites: vec![*suite],
            ..default_provider()
        };
        let (negotiated, _) = common::round_trip(
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(ours))
                    .with_protocol_versions(&[suite.version()])
                    .unwrap()
                    .with_root_certificates(key_type.root_store())
                    .with_no_client_auth(),
            ),
            server_config(rustls::crypto::ring::default_provider(), key_type),
        )
        .unwrap_or_else(|e| panic!("{:?} ours->ring failed: {e}", suite.suite()));
        assert_eq!(negotiated, suite.suite());

        // And the other way round, where the key type allows it.
        if !matches!(key_type, KeyType::Rsa2048 | KeyType::Rsa4096) {
            let ring_suite = ring_equivalent(suite.suite()).unwrap();
            let theirs = CryptoProvider {
                cipher_suites: vec![ring_suite],
                ..rustls::crypto::ring::default_provider()
            };
            let (negotiated, _) = common::round_trip(
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(theirs))
                        .with_protocol_versions(&[suite.version()])
                        .unwrap()
                        .with_root_certificates(key_type.root_store())
                        .with_no_client_auth(),
                ),
                server_config(default_provider(), key_type),
            )
            .unwrap_or_else(|e| panic!("{:?} ring->ours failed: {e}", suite.suite()));
            assert_eq!(negotiated, suite.suite());
        }
    }
}

fn ring_equivalent(suite: CipherSuite) -> Option<SupportedCipherSuite> {
    rustls::crypto::ring::ALL_CIPHER_SUITES
        .iter()
        .find(|candidate| candidate.suite() == suite)
        .copied()
}

/// Session resumption, which exercises the ticketer and the HKDF paths that
/// only run on a resumed handshake.
#[test]
fn resumption() {
    let key_type = KeyType::P256;

    let mut server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(key_type.chain(), key_type.key())
        .unwrap();
    server.ticketer = rustls_cryptoxide::Ticketer::new().unwrap();
    let server = Arc::new(server);

    for version in [&TLS13, &TLS12] {
        let client = client_config(default_provider(), key_type, version);

        // The first connection fills the client's session cache, the second
        // one resumes from it.
        for _ in 0..2 {
            common::round_trip(client.clone(), server.clone()).unwrap();
        }
    }
}

#[test]
fn rsa_keys_are_rejected_for_signing_with_a_clear_message() {
    let err = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(KeyType::Rsa2048.chain(), KeyType::Rsa2048.key())
        .unwrap_err();

    let message = err.to_string();
    assert!(
        message.contains("cannot sign with RSA"),
        "unhelpful error: {message}"
    );
}

#[test]
fn negotiates_the_expected_defaults() {
    let (suite, version) = common::round_trip(
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(KeyType::P256.root_store())
                .with_no_client_auth(),
        ),
        server_config(default_provider(), KeyType::P256),
    )
    .unwrap();

    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert_eq!(suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
}

// -------------------------------------------------------------------------
// Post-quantum key exchange
// -------------------------------------------------------------------------

/// Left to themselves, two endpoints pick the hybrid.
#[test]
fn defaults_negotiate_the_post_quantum_hybrid() {
    let (group, kind) = common::negotiated_kx_group(
        client_config(default_provider(), KeyType::P256, &TLS13),
        server_config(default_provider(), KeyType::P256),
    )
    .unwrap();

    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert_eq!(kind, HandshakeKind::Full);
}

/// A server that has never heard of ML-KEM costs no extra round trip.
///
/// *ring* has no post-quantum groups at all, so this is the fallback path:
/// the bare X25519 share that rustls sends alongside the hybrid one — which
/// it only does because `hybrid_component()` is implemented — is what saves
/// the `HelloRetryRequest`.
#[test]
fn a_classical_server_costs_no_extra_round_trip() {
    let (group, kind) = common::negotiated_kx_group(
        client_config(default_provider(), KeyType::P256, &TLS13),
        server_config(rustls::crypto::ring::default_provider(), KeyType::P256),
    )
    .unwrap();

    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(kind, HandshakeKind::Full);
}

/// And the contrast: with no group in common between the shares offered and
/// what the server wants, it really does take a second round trip.
///
/// Without this, the test above would pass just as well if rustls never sent
/// a hybrid key share in the first place.
#[test]
fn a_server_wanting_another_group_asks_again() {
    let restricted = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| CryptoProvider {
        kx_groups: groups,
        ..default_provider()
    };

    let (group, kind) = common::negotiated_kx_group(
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(restricted(vec![
                rustls_cryptoxide::kx::X25519MLKEM768,
                rustls_cryptoxide::kx::SECP521R1,
            ])))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(KeyType::P256.root_store())
            .with_no_client_auth(),
        ),
        server_config(
            restricted(vec![rustls_cryptoxide::kx::SECP521R1]),
            KeyType::P256,
        ),
    )
    .unwrap();

    assert_eq!(group, NamedGroup::secp521r1);
    assert_eq!(kind, HandshakeKind::FullWithHelloRetryRequest);
}

/// The hybrids survive a resumed handshake, where the key exchange runs again
/// alongside the ticket.
#[test]
fn the_hybrid_resumes() {
    let key_type = KeyType::P256;

    let mut server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(key_type.chain(), key_type.key())
        .unwrap();
    server.ticketer = rustls_cryptoxide::Ticketer::new().unwrap();
    let server = Arc::new(server);

    let client = client_config(default_provider(), key_type, &TLS13);
    for _ in 0..2 {
        common::round_trip(client.clone(), server.clone()).unwrap();
    }
}
