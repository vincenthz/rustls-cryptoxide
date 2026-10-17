//! A TLS client using the cryptoxide/eccoxide provider.
//!
//! ```shell
//! cargo run --example client                # defaults to www.rust-lang.org
//! cargo run --example client -- example.com
//! ```

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "www.rust-lang.org".to_string());

    // Install the provider as this process' default.  Everything that reaches
    // for `CryptoProvider::get_default()` — including `ClientConfig::builder()`
    // below — now uses cryptoxide and eccoxide.
    rustls_cryptoxide::default_provider()
        .install_default()
        .expect("a crypto provider was already installed");

    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let server_name = host.clone().try_into()?;
    let mut connection = rustls::ClientConnection::new(config, server_name)?;
    let mut socket = TcpStream::connect((host.as_str(), 443))?;
    let mut tls = rustls::Stream::new(&mut connection, &mut socket);

    tls.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: rustls-cryptoxide\r\n\r\n"
        )
        .as_bytes(),
    )?;

    // The handshake has completed by the time the first write goes out, so the
    // negotiated parameters can be reported now.
    let negotiated = tls.conn.negotiated_cipher_suite().unwrap();
    println!("connected to {host}");
    println!("  version: {:?}", tls.conn.protocol_version().unwrap());
    println!("  suite:   {:?}", negotiated.suite());

    let mut response = Vec::new();
    match tls.read_to_end(&mut response) {
        Ok(_) => (),
        // Many servers close without a `close_notify`; that is worth noting
        // but not worth failing over.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            eprintln!("note: peer closed the connection uncleanly");
        }
        Err(e) => return Err(e.into()),
    }

    let head = String::from_utf8_lossy(&response);
    println!("\n{}", head.lines().take(8).collect::<Vec<_>>().join("\n"));
    println!("\n[{} bytes received]", response.len());

    Ok(())
}
