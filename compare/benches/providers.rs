//! Times every provider on the same work.
//!
//! Two levels of measurement:
//!
//! * whole handshakes and bulk transfer, which is what an application feels;
//! * the individual primitives underneath, which is where a difference
//!   actually comes from.
//!
//! Both are driven entirely through rustls' provider traits, so each provider
//! is measured through the same code with no per-provider special cases.

use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundChunks,
    OutboundPlainMessage, Tls13AeadAlgorithm,
};
use rustls::crypto::tls13::OkmBlock;
use rustls::crypto::CryptoProvider;
use rustls::version::{TLS12, TLS13};
use rustls::{
    ContentType, ProtocolVersion, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion,
};
use rustls_provider_compare::{
    all_kx_group_names, configs, message, use_tickets, vectors, without_resumption, KeyType, Pair,
    PROVIDERS,
};

/// A record-sized plaintext, which is what the record layer really handles.
const RECORD: usize = 16 * 1024;

/// Bulk transfer size. Large enough for the per-connection costs to disappear.
const BULK: usize = 4 * 1024 * 1024;

fn handshakes(c: &mut Criterion) {
    for (label, version) in [("tls13", &TLS13), ("tls12", &TLS12)] {
        for key_type in [KeyType::P256, KeyType::P384, KeyType::Ed25519] {
            let mut group = c.benchmark_group(format!("handshake/{label}/{}", key_type.name()));
            for provider in PROVIDERS {
                // A provider that cannot hold this key type at all has
                // nothing to time.
                let Ok((client, server)) = configs(provider, provider, key_type, &[version]) else {
                    continue;
                };
                let client = without_resumption(&client);

                // Check that what is about to be timed really is a full
                // handshake. The first one always is; it is the second that
                // would quietly resume.
                for _ in 0..2 {
                    let mut pair = Pair::new(client.clone(), server.clone()).unwrap();
                    pair.handshake().unwrap();
                    assert_eq!(
                        pair.client.handshake_kind(),
                        Some(rustls::HandshakeKind::Full),
                        "{} resumed instead of handshaking",
                        provider.name
                    );
                }

                group.bench_function(provider.name, |b| {
                    b.iter(|| {
                        let mut pair = Pair::new(client.clone(), server.clone()).unwrap();
                        pair.handshake().unwrap();
                        pair
                    })
                });
            }
            group.finish();
        }
    }
}

fn resumed_handshakes(c: &mut Criterion) {
    for (label, version) in [("tls13", &TLS13), ("tls12", &TLS12)] {
        let mut group = c.benchmark_group(format!("handshake/{label}/resumed"));
        for provider in PROVIDERS {
            if provider.ticketer.is_none() {
                continue;
            }

            let (client, server) = configs(provider, provider, KeyType::P256, &[version]).unwrap();
            let mut client = Arc::unwrap_or_clone(client);
            let mut server = Arc::unwrap_or_clone(server);
            use_tickets(&mut client, &mut server, provider).unwrap();
            let (client, server) = (Arc::new(client), Arc::new(server));

            // Prime the client's ticket store, then check that the thing
            // being timed really is a resumption.
            let mut first = Pair::new(client.clone(), server.clone()).unwrap();
            first.handshake().unwrap();
            let mut check = Pair::new(client.clone(), server.clone()).unwrap();
            check.handshake().unwrap();
            assert!(check.resumed(), "{} did not resume", provider.name);

            group.bench_function(provider.name, |b| {
                b.iter(|| {
                    let mut pair = Pair::new(client.clone(), server.clone()).unwrap();
                    pair.handshake().unwrap();
                    pair
                })
            });
        }
        group.finish();
    }
}

fn bulk_transfer(c: &mut Criterion) {
    let payload = vec![0x5au8; BULK];

    for suite_name in [
        "TLS13_AES_128_GCM_SHA256",
        "TLS13_AES_256_GCM_SHA384",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    ] {
        let mut group = c.benchmark_group(format!("bulk/{suite_name}"));
        group.throughput(Throughput::Bytes(BULK as u64));
        group.sample_size(20);

        for provider in PROVIDERS {
            let Some((suite, version)) = named_suite(&provider.build(), suite_name) else {
                continue;
            };

            // Restrict the provider to the one suite under test.
            let mut restricted = provider.build();
            restricted.cipher_suites = vec![suite];
            let restricted = Arc::new(restricted);

            let client = rustls::ClientConfig::builder_with_provider(restricted.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(KeyType::P256.root_store())
                .with_no_client_auth();
            let server = rustls::ServerConfig::builder_with_provider(restricted)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(KeyType::P256.chain(), KeyType::P256.key())
                .unwrap();

            let (client, server) = (Arc::new(client), Arc::new(server));
            let mut pair = Pair::new(client.clone(), server.clone()).unwrap();
            pair.handshake().unwrap();
            assert_eq!(
                pair.client.negotiated_cipher_suite().unwrap().suite(),
                suite.suite(),
                "negotiated a suite other than the one under test"
            );

            // The handshake stays outside the timed loop: this benchmark is
            // about the record layer. Reusing one connection is safe here
            // because a run of this size stays far below the sequence number
            // and confidentiality limits of every suite measured.
            group.bench_function(provider.name, |b| {
                b.iter(|| pair.transfer(&payload).unwrap())
            });
        }
        group.finish();
    }
}

fn hashes(c: &mut Criterion) {
    let block = vec![0x5au8; RECORD];

    // Reached through the cipher suites, which is the only route a provider
    // is obliged to expose. SHA-256 and SHA-384 are the two TLS uses.
    for (label, suite_name) in [
        ("sha256", "TLS13_AES_128_GCM_SHA256"),
        ("sha384", "TLS13_AES_256_GCM_SHA384"),
    ] {
        let mut group = c.benchmark_group(format!("hash/{label}"));
        group.throughput(Throughput::Bytes(RECORD as u64));

        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some((suite, _)) = named_suite(&crypto, suite_name) else {
                continue;
            };
            let hash = suite.tls13().unwrap().common.hash_provider;

            group.bench_function(provider.name, |b| b.iter(|| hash.hash(&block)));
        }
        group.finish();
    }
}

fn key_schedules(c: &mut Criterion) {
    // HMAC and HKDF are only reachable through the `Hkdf` trait, which is
    // exactly how TLS 1.3 uses them.
    for (label, suite_name) in [
        ("sha256", "TLS13_AES_128_GCM_SHA256"),
        ("sha384", "TLS13_AES_256_GCM_SHA384"),
    ] {
        let mut group = c.benchmark_group(format!("hmac/{label}"));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some((suite, _)) = named_suite(&crypto, suite_name) else {
                continue;
            };
            let hkdf = suite.tls13().unwrap().hkdf_provider;
            let key = OkmBlock::new(&[0x0bu8; 32]);
            let message = vec![0x5au8; 256];

            group.bench_function(provider.name, |b| b.iter(|| hkdf.hmac_sign(&key, &message)));
        }
        group.finish();

        let mut group = c.benchmark_group(format!("hkdf/{label}"));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some((suite, _)) = named_suite(&crypto, suite_name) else {
                continue;
            };
            let hkdf = suite.tls13().unwrap().hkdf_provider;

            group.bench_function(provider.name, |b| {
                b.iter(|| {
                    // Extract then expand: one step of the TLS 1.3 schedule.
                    let expander = hkdf.extract_from_secret(Some(&[0x0bu8; 32]), &[0x5au8; 32]);
                    let mut out = [0u8; 32];
                    expander.expand_slice(&[b"tls13 key"], &mut out).unwrap();
                    out
                })
            });
        }
        group.finish();
    }

    // The TLS 1.2 PRF, which is the other consumer of HMAC.
    let mut group = c.benchmark_group("prf/sha256");
    for provider in PROVIDERS {
        let crypto = provider.build();
        let Some((suite, _)) = named_suite(&crypto, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
        else {
            continue;
        };
        let SupportedCipherSuite::Tls12(suite) = suite else {
            unreachable!("asked for a TLS 1.2 suite")
        };
        let prf = suite.prf_provider;

        group.bench_function(provider.name, |b| {
            b.iter(|| {
                let mut out = [0u8; 48];
                prf.for_secret(&mut out, &[0x0bu8; 48], b"master secret", &[0x5au8; 64]);
                out
            })
        });
    }
    group.finish();
}

fn aeads(c: &mut Criterion) {
    // Records are sealed and opened under strictly increasing sequence
    // numbers, as rustls does it. This is not optional: the aws-lc-rs
    // provider uses `TlsRecordSealingKey`, which refuses a sequence number it
    // has already seen, so re-encrypting at seq 0 fails outright. The other
    // three providers are stateless here and do not care.
    //
    // Long runs would eventually exhaust a key, so both keys are rebuilt
    // every `RECORDS_PER_KEY`. That costs one branch per iteration, paid
    // equally by every provider.
    const RECORDS_PER_KEY: u64 = 1 << 16;

    for suite_name in ["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"] {
        let mut seal = c.benchmark_group(format!("aead/{suite_name}/seal"));
        seal.throughput(Throughput::Bytes(RECORD as u64));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some((suite, _)) = named_suite(&crypto, suite_name) else {
                continue;
            };
            let aead = suite.tls13().unwrap().aead_alg;

            // `AeadKey` can only be built from outside rustls at its maximum
            // length of 32, so this covers the 32-byte-key suites.
            // AES-128-GCM is measured end to end by `bulk/` instead.
            assert_eq!(aead.key_len(), 32);
            let plaintext = vec![0x5au8; RECORD];
            let mut encrypter = new_encrypter(aead);
            let mut seq = 0u64;

            seal.bench_function(provider.name, |b| {
                b.iter(|| {
                    if seq == RECORDS_PER_KEY {
                        encrypter = new_encrypter(aead);
                        seq = 0;
                    }
                    let sealed = encrypter
                        .encrypt(
                            OutboundPlainMessage {
                                typ: ContentType::ApplicationData,
                                version: ProtocolVersion::TLSv1_3,
                                payload: OutboundChunks::Single(&plaintext),
                            },
                            seq,
                        )
                        .unwrap();
                    seq += 1;
                    sealed
                })
            });
        }
        seal.finish();

        let mut open = c.benchmark_group(format!("aead/{suite_name}/open"));
        open.throughput(Throughput::Bytes(RECORD as u64));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some((suite, _)) = named_suite(&crypto, suite_name) else {
                continue;
            };
            let aead = suite.tls13().unwrap().aead_alg;

            // A record's ciphertext depends on its sequence number, so a run
            // of records is sealed up front and then opened in the same order.
            const BATCH: u64 = 256;
            let mut encrypter = new_encrypter(aead);
            let sealed: Vec<Vec<u8>> = (0..BATCH)
                .map(|seq| {
                    encrypter
                        .encrypt(
                            OutboundPlainMessage {
                                typ: ContentType::ApplicationData,
                                version: ProtocolVersion::TLSv1_3,
                                payload: OutboundChunks::Single(&vec![0x5au8; RECORD]),
                            },
                            seq,
                        )
                        .unwrap()
                        .payload
                        .as_ref()
                        .to_vec()
                })
                .collect();

            let mut decrypter = new_decrypter(aead);
            let mut scratch = sealed[0].clone();
            let mut seq = 0u64;

            // Prove the round trip before timing it, so nothing is timed on a
            // rejection path.
            scratch.copy_from_slice(&sealed[0]);
            decrypter
                .decrypt(inbound(&mut scratch), 0)
                .expect("could not open its own record");
            decrypter = new_decrypter(aead);

            open.bench_function(provider.name, |b| {
                b.iter(|| {
                    if seq == BATCH {
                        decrypter = new_decrypter(aead);
                        seq = 0;
                    }
                    // Decryption happens in place, so each iteration needs a
                    // fresh copy. Every provider pays the same copy.
                    scratch.copy_from_slice(&sealed[seq as usize]);
                    let opened = decrypter
                        .decrypt(inbound(&mut scratch), seq)
                        .unwrap()
                        .payload
                        .len();
                    seq += 1;
                    opened
                })
            });
        }
        open.finish();
    }
}

/// The fixed key and IV every AEAD benchmark uses.
fn new_encrypter(aead: &'static dyn Tls13AeadAlgorithm) -> Box<dyn MessageEncrypter> {
    aead.encrypter(AeadKey::from([0x2bu8; 32]), Iv::new([0x1au8; 12]))
}

fn new_decrypter(aead: &'static dyn Tls13AeadAlgorithm) -> Box<dyn MessageDecrypter> {
    aead.decrypter(AeadKey::from([0x2bu8; 32]), Iv::new([0x1au8; 12]))
}

/// An encrypted record, ready to be opened.
///
/// The outer version is not authenticated in TLS 1.3 and rustls records it as
/// 1.2 on the wire, which is what the decrypters expect to see.
fn inbound(payload: &mut [u8]) -> InboundOpaqueMessage<'_> {
    InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        payload,
    )
}

/// One complete key exchange: both ends of what a handshake does once.
///
/// Not just the client's half, which is the natural thing to measure for a
/// Diffie-Hellman: a KEM ciphertext only exists once the client's key is
/// known, so there is no peer share to precompute and hand to a fresh client
/// each iteration. Measuring the whole exchange is the one shape that means
/// the same thing for every group.
fn key_exchanges(c: &mut Criterion) {
    for group_name in all_kx_group_names() {
        let mut group = c.benchmark_group(format!("kx/{group_name}"));
        for provider in PROVIDERS {
            let Some(crypto) = provider.with_only_kx_group(&group_name) else {
                continue;
            };
            let kx_group = crypto.kx_groups[0];

            group.bench_function(provider.name, |b| {
                b.iter(|| {
                    let ours = kx_group.start().unwrap();
                    let theirs = kx_group.start_and_complete(ours.pub_key()).unwrap();
                    ours.complete(&theirs.pub_key).unwrap()
                })
            });
        }
        group.finish();
    }
}

fn signature_verification(c: &mut Criterion) {
    let message = message();

    for vector in vectors() {
        let mut group = c.benchmark_group(format!("verify/{:?}", vector.scheme));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Some(algorithm) = first_algorithm(&crypto, vector.scheme) else {
                continue;
            };

            algorithm
                .verify_signature(&vector.public_key, &message, &vector.signature)
                .unwrap_or_else(|e| {
                    panic!(
                        "{} rejects a valid {:?} signature: {e:?}",
                        provider.name, vector.scheme
                    )
                });

            group.bench_function(provider.name, |b| {
                b.iter(|| {
                    algorithm
                        .verify_signature(&vector.public_key, &message, &vector.signature)
                        .unwrap()
                })
            });
        }
        group.finish();
    }
}

fn signing(c: &mut Criterion) {
    // TLS signs a fixed-size blob: a context string plus a transcript hash.
    let to_sign = vec![0x5au8; 130];

    for key_type in KeyType::ALL {
        let mut group = c.benchmark_group(format!("sign/{}", key_type.name()));
        for provider in PROVIDERS {
            let crypto = provider.build();
            let Ok(key) = crypto.key_provider.load_private_key(key_type.key()) else {
                continue;
            };

            let offered: Vec<SignatureScheme> = crypto
                .signature_verification_algorithms
                .mapping
                .iter()
                .map(|(scheme, _)| *scheme)
                .collect();
            let Some(signer) = key.choose_scheme(&offered) else {
                continue;
            };

            group.bench_function(provider.name, |b| b.iter(|| signer.sign(&to_sign).unwrap()));
        }
        group.finish();
    }
}

/// Find a provider's suite by the name `Debug` gives it, with the protocol
/// version it belongs to.
fn named_suite(
    crypto: &CryptoProvider,
    name: &str,
) -> Option<(SupportedCipherSuite, &'static SupportedProtocolVersion)> {
    crypto
        .cipher_suites
        .iter()
        .find(|suite| format!("{:?}", suite.suite()) == name)
        .map(|suite| (*suite, suite.version()))
}

/// The algorithm a TLS 1.3 peer would use for `scheme`, which is the first in
/// the provider's mapping.
fn first_algorithm(
    crypto: &CryptoProvider,
    scheme: SignatureScheme,
) -> Option<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> {
    crypto
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(mapped, _)| *mapped == scheme)
        .and_then(|(_, algorithms)| algorithms.first())
        .copied()
}

criterion_group!(
    benches,
    handshakes,
    resumed_handshakes,
    bulk_transfer,
    hashes,
    key_schedules,
    aeads,
    key_exchanges,
    signature_verification,
    signing,
);
criterion_main!(benches);
