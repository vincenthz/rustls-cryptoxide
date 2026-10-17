//! Shared helpers: loading the test key material, and running a handshake
//! between two rustls endpoints in memory.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};

pub const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

/// The key types the test certificates cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    P256,
    P384,
    P521,
    Ed25519,
    Rsa2048,
    Rsa4096,
}

impl KeyType {
    pub fn stem(self) -> &'static str {
        match self {
            Self::P256 => "p256",
            Self::P384 => "p384",
            Self::P521 => "p521",
            Self::Ed25519 => "ed25519",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa4096 => "rsa4096",
        }
    }

    /// The chain a peer presents: leaf first, then its issuer.
    pub fn chain(self) -> Vec<CertificateDer<'static>> {
        Self::certs_in(&format!("{DATA}/{}.chain.pem", self.stem()))
    }

    pub fn key(self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_file(format!("{DATA}/{}.key.pem", self.stem())).unwrap()
    }

    /// A root store trusting this key type's test CA.
    pub fn root_store(self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        for cert in Self::certs_in(&format!("{DATA}/{}.ca.pem", self.stem())) {
            roots.add(cert).unwrap();
        }
        roots
    }

    fn certs_in(path: &str) -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_file_iter(path)
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

/// Drive a client and a server connection against each other until both have
/// finished the handshake.
///
/// The two are joined by copying each side's outgoing bytes into the other's
/// input, which exercises the record layer without needing sockets.
pub fn handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    for _ in 0..20 {
        client_to_server(client, server, &mut Vec::new())?;
        server_to_client(client, server, &mut Vec::new())?;

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }

    panic!("handshake did not settle");
}

/// Complete a handshake and report the key exchange group both ends settled
/// on, and whether it took a `HelloRetryRequest` to get there.
///
/// Neither is visible in the suite or the version, so a client that quietly
/// fell back to another group — or to the classical half of a hybrid, or to
/// a second round trip — would otherwise look like a plain success.
pub fn negotiated_kx_group(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
) -> Result<(rustls::NamedGroup, rustls::HandshakeKind), rustls::Error> {
    let server_name = "localhost".try_into().unwrap();
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server = ServerConnection::new(server_config)?;

    handshake(&mut client, &mut server)?;

    let client_group = client.negotiated_key_exchange_group().unwrap().name();
    let server_group = server.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(client_group, server_group, "the two ends disagree");

    Ok((client_group, client.handshake_kind().unwrap()))
}

/// Complete a handshake and send application data both ways, returning the
/// negotiated suite and protocol version as seen by the client.
pub fn round_trip(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
) -> Result<(rustls::CipherSuite, rustls::ProtocolVersion), rustls::Error> {
    let server_name = "localhost".try_into().unwrap();
    let mut client = ClientConnection::new(client_config, server_name)?;
    let mut server = ServerConnection::new(server_config)?;

    handshake(&mut client, &mut server)?;

    // Larger than one TLS record, so record fragmentation and the sequence
    // number advancing are covered too.
    let request: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
    client.writer().write_all(&request).unwrap();

    let mut received = Vec::new();
    client_to_server(&mut client, &mut server, &mut received)?;
    assert_eq!(received, request);

    server.writer().write_all(b"pong").unwrap();
    let mut received = Vec::new();
    server_to_client(&mut client, &mut server, &mut received)?;
    assert_eq!(received, b"pong");

    Ok((
        client.negotiated_cipher_suite().unwrap().suite(),
        client.protocol_version().unwrap(),
    ))
}

/// Move every byte the client wants to send into the server, draining the
/// server's plaintext into `plaintext` as it appears.
///
/// Draining as we go matters: rustls caps how much decrypted data it will
/// hold for an application that is not reading.
fn client_to_server(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    plaintext: &mut Vec<u8>,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }

    let mut cursor = &wire[..];
    while !cursor.is_empty() {
        server.read_tls(&mut cursor).unwrap();
        server.process_new_packets()?;
        drain(&mut server.reader(), plaintext);
    }
    Ok(())
}

fn server_to_client(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    plaintext: &mut Vec<u8>,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut wire).unwrap();
    }

    let mut cursor = &wire[..];
    while !cursor.is_empty() {
        client.read_tls(&mut cursor).unwrap();
        client.process_new_packets()?;
        drain(&mut client.reader(), plaintext);
    }
    Ok(())
}

/// Read whatever plaintext is available, treating "nothing yet" as success.
///
/// rustls' reader reports `WouldBlock` rather than end-of-file while the
/// connection is still open, so that has to be tolerated.
fn drain(reader: &mut impl Read, out: &mut Vec<u8>) {
    match reader.read_to_end(out) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
        Err(e) => panic!("reading plaintext failed: {e}"),
    }
}
