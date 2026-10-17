//! A TLS server using the cryptoxide/eccoxide provider.
//!
//! ```shell
//! cargo run --example server
//! # then, in another terminal:
//! cargo run --example client -- localhost      # fails: unknown CA
//! curl --cacert tests/data/p256.ca.pem https://localhost:4443/
//! ```
//!
//! The default certificate is the P-256 one from `tests/data`, so the CA to
//! trust is `tests/data/p256.ca.pem`.  Pass a chain and a key to use your own:
//!
//! ```shell
//! cargo run --example server -- my.chain.pem my.key.pem
//! ```
//!
//! The key must be ECDSA (P-256, P-384 or P-521) or Ed25519: this provider
//! verifies RSA signatures but does not produce them.

use std::io::Write;
use std::net::TcpListener;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const ADDRESS: &str = "127.0.0.1:4443";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let chain_path = args
        .next()
        .unwrap_or_else(|| format!("{}/tests/data/p256.chain.pem", env!("CARGO_MANIFEST_DIR")));
    let key_path = args
        .next()
        .unwrap_or_else(|| format!("{}/tests/data/p256.key.pem", env!("CARGO_MANIFEST_DIR")));

    let chain = CertificateDer::pem_file_iter(&chain_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&key_path)?;

    // Passing the provider explicitly, rather than installing it as the
    // process default, is what a library should do.
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls_cryptoxide::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(chain, key)?;

    // Optional: let clients resume, using the AES-256-GCM ticketer.
    config.ticketer = rustls_cryptoxide::Ticketer::new()?;

    let config = Arc::new(config);
    let listener = TcpListener::bind(ADDRESS)?;
    println!("listening on https://{ADDRESS} (certificate: {chain_path})");

    for socket in listener.incoming() {
        let mut socket = socket?;
        let config = config.clone();

        std::thread::spawn(move || {
            if let Err(e) = serve(&mut socket, config) {
                eprintln!("connection failed: {e}");
            }
        });
    }

    Ok(())
}

fn serve(
    socket: &mut std::net::TcpStream,
    config: Arc<rustls::ServerConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = rustls::ServerConnection::new(config)?;
    connection.complete_io(socket)?;

    let suite = connection.negotiated_cipher_suite().unwrap();
    println!(
        "{:?} {:?} from {}",
        connection.protocol_version().unwrap(),
        suite.suite(),
        socket.peer_addr()?
    );

    let body = format!(
        "served by rustls-cryptoxide over {:?} with {:?}\n",
        connection.protocol_version().unwrap(),
        suite.suite()
    );

    {
        let mut tls = rustls::Stream::new(&mut connection, socket);
        tls.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )?;
        tls.flush()?;
    }

    // Shut the TLS session down cleanly before the socket goes away.
    connection.send_close_notify();
    connection.complete_io(socket)?;
    Ok(())
}
