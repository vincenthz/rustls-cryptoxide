//! Machinery shared by the comparison binary, the interop test and the
//! benchmarks.
//!
//! Everything here is written against rustls' own provider traits, so no
//! provider gets special treatment: the same code path measures all of them,
//! and anything a provider does differently shows up as a difference in the
//! result rather than as a difference in the harness.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ProducesTickets;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};

/// How a provider builds a session ticket encrypter, where it has one.
type NewTicketer = fn() -> Result<Arc<dyn ProducesTickets>, rustls::Error>;

/// One provider under comparison.
pub struct Provider {
    /// Short name used in table rows and benchmark ids.
    pub name: &'static str,
    /// The crates that actually do the arithmetic.
    pub backend: &'static str,
    /// Whether any of it is C or assembly rather than Rust.
    pub pure_rust: bool,
    build: fn() -> CryptoProvider,
    /// A TLS 1.2/1.3 session ticket encrypter, if the provider ships one.
    ///
    /// This sits outside `CryptoProvider`, so a provider can be complete for
    /// handshaking and still leave a server unable to issue tickets.
    pub ticketer: Option<NewTicketer>,
    /// Every key exchange group the provider implements, where that is more
    /// than it offers by default.
    ///
    /// Providers hold some groups back — the bare ML-KEM ones, and one of the
    /// two hybrids — so reading `CryptoProvider::kx_groups` alone would report
    /// them as missing. `None` means the two lists are the same.
    all_kx_groups: Option<&'static [&'static dyn SupportedKxGroup]>,
}

impl Provider {
    /// A fresh `CryptoProvider`.
    ///
    /// `CryptoProvider` is cheap to build but not `Copy`, and installing one
    /// process-wide would defeat the purpose of comparing several, so every
    /// call site builds its own and passes it explicitly.
    pub fn build(&self) -> CryptoProvider {
        (self.build)()
    }

    pub fn shared(&self) -> Arc<CryptoProvider> {
        Arc::new(self.build())
    }

    /// Every key exchange group this provider implements, offered by default
    /// or not.
    pub fn all_kx_groups(&self) -> Vec<&'static dyn SupportedKxGroup> {
        match self.all_kx_groups {
            Some(groups) => groups.to_vec(),
            None => self.build().kx_groups,
        }
    }

    /// Whether the named group is one this provider offers without being asked.
    pub fn offers_kx_group_by_default(&self, name: &str) -> bool {
        self.build().kx_groups.iter().any(|kx| kx_name(*kx) == name)
    }

    /// A `CryptoProvider` offering exactly the named key exchange group, or
    /// `None` if this provider does not implement it at all.
    ///
    /// Pinning one group is the only way to compare them: left to negotiate,
    /// two providers only ever exercise whichever group they both prefer.
    pub fn with_only_kx_group(&self, name: &str) -> Option<CryptoProvider> {
        let kx_groups: Vec<_> = self
            .all_kx_groups()
            .into_iter()
            .filter(|kx| kx_name(*kx) == name)
            .collect();

        (!kx_groups.is_empty()).then(|| CryptoProvider {
            kx_groups,
            ..self.build()
        })
    }
}

/// The name a key exchange group is known by in tables and test output.
pub fn kx_name(group: &dyn SupportedKxGroup) -> String {
    format!("{:?}", group.name())
}

/// Every key exchange group name any provider implements, in a stable order.
pub fn all_kx_group_names() -> Vec<String> {
    let mut names: Vec<String> = PROVIDERS
        .iter()
        .flat_map(|p| p.all_kx_groups())
        .map(kx_name)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Every provider this harness knows how to drive.
pub static PROVIDERS: &[Provider] = &[
    Provider {
        name: "cryptoxide",
        backend: "cryptoxide + eccoxide",
        pure_rust: true,
        build: rustls_cryptoxide::default_provider,
        ticketer: Some(rustls_cryptoxide::Ticketer::new),
        all_kx_groups: Some(rustls_cryptoxide::ALL_KX_GROUPS),
    },
    Provider {
        name: "rustcrypto",
        backend: "RustCrypto (aes-gcm, p256, rsa, ...)",
        pure_rust: true,
        build: rustls_rustcrypto::provider,
        ticketer: None,
        all_kx_groups: None,
    },
    Provider {
        name: "ring",
        backend: "ring (C + assembly)",
        pure_rust: false,
        build: rustls::crypto::ring::default_provider,
        ticketer: Some(rustls::crypto::ring::Ticketer::new),
        all_kx_groups: Some(rustls::crypto::ring::ALL_KX_GROUPS),
    },
    #[cfg(feature = "aws-lc-rs")]
    Provider {
        name: "aws-lc-rs",
        backend: "aws-lc-rs (C + assembly)",
        pure_rust: false,
        build: rustls::crypto::aws_lc_rs::default_provider,
        ticketer: Some(rustls::crypto::aws_lc_rs::Ticketer::new),
        all_kx_groups: Some(rustls::crypto::aws_lc_rs::ALL_KX_GROUPS),
    },
];

/// Look a provider up by the name the tables use.
pub fn provider(name: &str) -> &'static Provider {
    PROVIDERS
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no provider named {name}"))
}

/// The certificate key types the shared test data covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    P256,
    P384,
    P521,
    Ed25519,
    Rsa2048,
}

impl KeyType {
    pub const ALL: &'static [Self] = &[
        Self::P256,
        Self::P384,
        Self::P521,
        Self::Ed25519,
        Self::Rsa2048,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::P521 => "p521",
            Self::Ed25519 => "ed25519",
            Self::Rsa2048 => "rsa2048",
        }
    }

    pub fn chain(self) -> Vec<CertificateDer<'static>> {
        certs_in(&format!("{DATA}/{}.chain.pem", self.name()))
    }

    pub fn key(self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_file(format!("{DATA}/{}.key.pem", self.name())).unwrap()
    }

    pub fn root_store(self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for cert in certs_in(&format!("{DATA}/{}.ca.pem", self.name())) {
            roots.add(cert).unwrap();
        }
        roots
    }
}

/// The library's own test data, reused rather than duplicated.
pub const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/data");

fn certs_in(path: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .map(Result::unwrap)
        .collect()
}

/// Build a client and a server config, each with its own provider.
///
/// Passing two different providers is the point: it makes one side's record
/// layer, key exchange and signatures verify against the other's.
pub fn configs(
    client_provider: &Provider,
    server_provider: &Provider,
    key_type: KeyType,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), rustls::Error> {
    configs_from(
        client_provider.build(),
        server_provider.build(),
        key_type,
        versions,
    )
}

/// The same, from two `CryptoProvider`s that have already been adjusted —
/// pinned to one cipher suite or one key exchange group, say.
pub fn configs_from(
    client_provider: CryptoProvider,
    server_provider: CryptoProvider,
    key_type: KeyType,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), rustls::Error> {
    let client = ClientConfig::builder_with_provider(Arc::new(client_provider))
        .with_protocol_versions(versions)?
        .with_root_certificates(key_type.root_store())
        .with_no_client_auth();

    let server = ServerConfig::builder_with_provider(Arc::new(server_provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(key_type.chain(), key_type.key())?;

    Ok((Arc::new(client), Arc::new(server)))
}

/// A copy of `client` that never resumes.
///
/// Worth being explicit about: a `ClientConfig` resumes by default, and
/// reusing one across handshakes means only the first is a full handshake.
pub fn without_resumption(client: &Arc<ClientConfig>) -> Arc<ClientConfig> {
    let mut config = Arc::unwrap_or_clone(client.clone());
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

/// Turn a server config into one that resumes with session tickets, and a
/// client config that will present them.
///
/// The stateful session cache is switched off so that a resumed handshake
/// really goes through the provider's ticket encrypter rather than a
/// server-side lookup.
pub fn use_tickets(
    client: &mut ClientConfig,
    server: &mut ServerConfig,
    server_provider: &Provider,
) -> Result<(), rustls::Error> {
    let Some(ticketer) = server_provider.ticketer else {
        return Err(rustls::Error::General(format!(
            "{} has no ticketer",
            server_provider.name
        )));
    };

    server.ticketer = ticketer()?;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    // Not a small cache: rustls divides the requested session count by
    // `MAX_TLS13_TICKETS_PER_SERVER` (8) to size its server-name cache, and a
    // one-server cache evicts the entry it has just inserted.
    client.resumption = rustls::client::Resumption::in_memory_sessions(256);
    Ok(())
}

/// A connected pair of endpoints, joined by in-memory buffers.
pub struct Pair {
    pub client: ClientConnection,
    pub server: ServerConnection,
}

impl Pair {
    pub fn new(
        client_config: Arc<ClientConfig>,
        server_config: Arc<ServerConfig>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            client: ClientConnection::new(client_config, "localhost".try_into().unwrap())?,
            server: ServerConnection::new(server_config)?,
        })
    }

    /// Whether the completed handshake resumed a previous session.
    pub fn resumed(&self) -> bool {
        self.server.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
    }

    /// Run the handshake to completion.
    pub fn handshake(&mut self) -> Result<(), rustls::Error> {
        for _ in 0..20 {
            self.client_to_server(&mut Vec::new())?;
            self.server_to_client(&mut Vec::new())?;

            if !self.client.is_handshaking() && !self.server.is_handshaking() {
                // A TLS 1.3 server sends its tickets after the handshake, so
                // one more pass is needed for the client to store them.
                self.server_to_client(&mut Vec::new())?;
                return Ok(());
            }
        }
        panic!("handshake did not settle");
    }

    /// Send `payload` client-to-server and check every byte arrives.
    pub fn transfer(&mut self, payload: &[u8]) -> Result<(), rustls::Error> {
        let mut written = 0;
        let mut received = Vec::with_capacity(payload.len());

        // Interleave writing and flushing: rustls buffers outgoing plaintext,
        // so writing megabytes before moving any of it would measure
        // allocation as much as encryption.
        while written < payload.len() || self.client.wants_write() {
            let chunk = (payload.len() - written).min(64 * 1024);
            if chunk > 0 {
                self.client
                    .writer()
                    .write_all(&payload[written..written + chunk])
                    .unwrap();
                written += chunk;
            }
            self.client_to_server(&mut received)?;
        }

        assert_eq!(received.len(), payload.len(), "short read");
        Ok(())
    }

    fn client_to_server(&mut self, plaintext: &mut Vec<u8>) -> Result<(), rustls::Error> {
        let mut wire = Vec::new();
        while self.client.wants_write() {
            self.client.write_tls(&mut wire).unwrap();
        }

        let mut cursor = &wire[..];
        while !cursor.is_empty() {
            self.server.read_tls(&mut cursor).unwrap();
            self.server.process_new_packets()?;
            // rustls caps how much plaintext it holds for an application that
            // is not reading, so drain as we go.
            drain(&mut self.server.reader(), plaintext);
        }
        Ok(())
    }

    fn server_to_client(&mut self, plaintext: &mut Vec<u8>) -> Result<(), rustls::Error> {
        let mut wire = Vec::new();
        while self.server.wants_write() {
            self.server.write_tls(&mut wire).unwrap();
        }

        let mut cursor = &wire[..];
        while !cursor.is_empty() {
            self.client.read_tls(&mut cursor).unwrap();
            self.client.process_new_packets()?;
            drain(&mut self.client.reader(), plaintext);
        }
        Ok(())
    }
}

fn drain(reader: &mut impl Read, into: &mut Vec<u8>) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => into.extend_from_slice(&buf[..n]),
            Err(_) => return,
        }
    }
}

/// The public key bits inside a `SubjectPublicKeyInfo`.
///
/// `SignatureVerificationAlgorithm::verify_signature` takes the bare key, not
/// the SPKI wrapper the test data stores, so unwrap one level:
///
/// ```text
/// SEQUENCE {
///   SEQUENCE { algorithm OID, parameters }
///   BIT STRING { key }
/// }
/// ```
pub fn spki_public_key(der: &[u8]) -> Vec<u8> {
    let outer = expect_tlv(der, 0x30);
    let algorithm_len = expect_tlv(outer, 0x30).len();
    // Step over the algorithm identifier, header included, to reach the key.
    let rest = &outer[header_len(outer) + algorithm_len..];

    let bit_string = expect_tlv(rest, 0x03);
    assert_eq!(
        bit_string[0], 0,
        "public key is not a whole number of bytes"
    );
    bit_string[1..].to_vec()
}

/// The contents of the first TLV in `der`, which must have tag `tag`.
fn expect_tlv(der: &[u8], tag: u8) -> &[u8] {
    assert_eq!(der[0], tag, "unexpected DER tag");
    let header = header_len(der);
    let len = match der[1] {
        short if short < 0x80 => usize::from(short),
        long => der[2..2 + usize::from(long & 0x7f)]
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)),
    };
    &der[header..header + len]
}

fn header_len(der: &[u8]) -> usize {
    match der[1] {
        short if short < 0x80 => 2,
        long => 2 + usize::from(long & 0x7f),
    }
}

/// A signature to verify: which scheme, over what, with which key.
pub struct Vector {
    pub scheme: rustls::SignatureScheme,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The message every stored signature was made over.
pub fn message() -> Vec<u8> {
    std::fs::read(format!("{DATA}/message.bin")).unwrap()
}

/// One signature per scheme, drawn from the library's own test data.
pub fn vectors() -> Vec<Vector> {
    use rustls::SignatureScheme as S;

    // (scheme, key file, signature file). RSA keys are already stored as bare
    // `RSAPublicKey`, which is the encoding webpki wants, so only the ECDSA
    // and EdDSA keys need unwrapping.
    [
        (
            S::ECDSA_NISTP256_SHA256,
            "p256.spki.der",
            "p256.ecdsa-sha256.sig",
        ),
        (
            S::ECDSA_NISTP384_SHA384,
            "p384.spki.der",
            "p384.ecdsa-sha384.sig",
        ),
        (
            S::ECDSA_NISTP521_SHA512,
            "p521.spki.der",
            "p521.ecdsa-sha512.sig",
        ),
        (S::ED25519, "ed25519.spki.der", "ed25519.sig"),
        (
            S::RSA_PKCS1_SHA256,
            "rsa2048.pubkey.der",
            "rsa2048.pkcs1-sha256.sig",
        ),
        (
            S::RSA_PSS_SHA256,
            "rsa2048.pubkey.der",
            "rsa2048.pss-sha256.sig",
        ),
    ]
    .into_iter()
    .map(|(scheme, key, signature)| {
        let key = std::fs::read(format!("{DATA}/{key}")).unwrap();
        Vector {
            scheme,
            public_key: match scheme {
                S::RSA_PKCS1_SHA256 | S::RSA_PSS_SHA256 => key,
                _ => spki_public_key(&key),
            },
            signature: std::fs::read(format!("{DATA}/{signature}")).unwrap(),
        }
    })
    .collect()
}
