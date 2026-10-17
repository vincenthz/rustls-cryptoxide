//! Handshakes against real servers on the public internet.
//!
//! These need network access, so they are ignored by default:
//!
//! ```shell
//! cargo test --test network -- --ignored --nocapture
//! ```

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::{ClientConfig, ClientConnection, RootCertStore};

fn config() -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls_cryptoxide::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth(),
    )
}

/// Fetch `/` and return the negotiated parameters plus the status line.
fn fetch(host: &str, port: u16) -> Result<(String, String), Box<dyn std::error::Error>> {
    let mut connection = ClientConnection::new(config(), host.to_string().try_into()?)?;
    let mut socket = TcpStream::connect((host, port))?;
    let mut tls = rustls::Stream::new(&mut connection, &mut socket);

    // Writing drives the handshake to completion, so the negotiated
    // parameters can be read afterwards.
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;

    let parameters = format!(
        "{:?} {:?} {:?}",
        tls.conn.protocol_version().ok_or("no version")?,
        tls.conn
            .negotiated_cipher_suite()
            .ok_or("no suite")?
            .suite(),
        tls.conn
            .negotiated_key_exchange_group()
            .ok_or("no group")?
            .name()
    );

    let mut response = Vec::new();
    match tls.read_to_end(&mut response) {
        Ok(_) => (),
        // A missing close_notify is extremely common; the response is still
        // usable.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => (),
        Err(e) => return Err(e.into()),
    }

    let status = String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();

    Ok((parameters, status))
}

/// A spread of certificate types found on the public web: RSA at two sizes,
/// and ECDSA on P-256 and P-384.
#[test]
#[ignore = "requires network access"]
fn real_servers() {
    let hosts = [
        "www.rust-lang.org",
        "example.com",
        "github.com",
        "rsa2048.badssl.com",
        "rsa4096.badssl.com",
        "ecc256.badssl.com",
        "ecc384.badssl.com",
        "tls-v1-2.badssl.com:1012",
    ];

    let mut failures = Vec::new();
    for host in hosts {
        // badssl serves some of its variants on non-default ports.
        let (host, port) = match host.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap()),
            None => (host, 443),
        };

        match fetch(host, port) {
            Ok((parameters, status)) => println!("{host}: {parameters} — {status}"),
            Err(e) => {
                println!("{host}: FAILED: {e}");
                failures.push(host);
            }
        }
    }

    assert!(failures.is_empty(), "failed against {failures:?}");
}

/// The post-quantum hybrid, against servers that have deployed it.
///
/// A handshake here is worth more than the self-tests: these are production
/// servers running someone else's ML-KEM, so agreeing on a secret means the
/// share layout and the key schedule match an implementation this crate has
/// never seen.
#[test]
#[ignore = "requires network access"]
fn real_servers_over_the_post_quantum_hybrid() {
    // Both of these have offered X25519MLKEM768 since 2025; if one stops, the
    // failure to look at is the group in the output, not the handshake.
    let hosts = ["cloudflare.com", "www.google.com"];

    let mut failures = Vec::new();
    for host in hosts {
        match fetch(host, 443) {
            Ok((parameters, status)) => {
                println!("{host}: {parameters} — {status}");
                if !parameters.contains("X25519MLKEM768") {
                    failures.push(format!("{host} did not use the hybrid: {parameters}"));
                }
            }
            Err(e) => failures.push(format!("{host}: {e}")),
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An expired certificate must be rejected.
#[test]
#[ignore = "requires network access"]
fn rejects_expired_certificate() {
    let err = fetch("expired.badssl.com", 443).unwrap_err().to_string();
    assert!(
        err.contains("certificate expired"),
        "unexpected error: {err}"
    );
}

/// A certificate for the wrong name must be rejected.
#[test]
#[ignore = "requires network access"]
fn rejects_wrong_host() {
    let err = fetch("wrong.host.badssl.com", 443).unwrap_err().to_string();
    assert!(
        err.contains("certificate not valid for name"),
        "unexpected error: {err}"
    );
}

/// An untrusted issuer must be rejected.
#[test]
#[ignore = "requires network access"]
fn rejects_self_signed() {
    let err = fetch("self-signed.badssl.com", 443)
        .unwrap_err()
        .to_string();
    assert!(err.contains("UnknownIssuer"), "unexpected error: {err}");
}
