//! Handshakes every provider against every other provider.
//!
//! A provider that only ever talks to itself proves very little: both sides
//! can agree on the same wrong answer. Running each provider's client against
//! each provider's server means the record layer, the key schedule, the key
//! exchange encodings and the signature encodings are all checked against
//! three independent implementations.
//!
//! The tests print a grid and then assert on it. The expectation for a
//! cross-provider pair is derived, not hard-coded: a pair must succeed if and
//! only if each side succeeds when talking to itself. That way adding a
//! provider, or a curve, needs no change here.

use std::fmt::Write as _;
use std::sync::Arc;

use rustls::version::{TLS12, TLS13};
use rustls::SupportedProtocolVersion;
use rustls_provider_compare::{
    all_kx_group_names, configs, configs_from, kx_name, use_tickets, KeyType, Pair, Provider,
    PROVIDERS,
};

/// What happened for one (client, server) pairing.
#[derive(Clone, PartialEq, Eq)]
enum Outcome {
    Ok,
    Failed(String),
}

impl Outcome {
    fn is_ok(&self) -> bool {
        *self == Self::Ok
    }

    fn reason(&self) -> &str {
        match self {
            Self::Ok => "ok",
            Self::Failed(why) => why,
        }
    }
}

/// Handshake `client` against `server`, and move a little application data so
/// that the negotiated keys are exercised in both directions.
fn attempt(
    client: &Provider,
    server: &Provider,
    key_type: KeyType,
    version: &'static SupportedProtocolVersion,
) -> Outcome {
    let result = configs(client, server, key_type, &[version]).and_then(|(c, s)| {
        let mut pair = Pair::new(c, s)?;
        pair.handshake()?;

        assert_eq!(
            pair.client.protocol_version(),
            Some(version.version),
            "negotiated a version other than the only one offered"
        );

        pair.transfer(&payload(20_000))
    });

    match result {
        Ok(()) => Outcome::Ok,
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Run one full client × server grid and check it against the diagonal.
fn grid(
    label: &str,
    run: impl Fn(&Provider, &Provider) -> Outcome,
) -> Vec<((&'static str, &'static str), Outcome)> {
    let mut results = Vec::new();
    for client in PROVIDERS {
        for server in PROVIDERS {
            results.push(((client.name, server.name), run(client, server)));
        }
    }

    print!("{}", render(label, &results));
    results
}

/// A pairing is expected to work exactly when both sides can do it alone.
///
/// The diagonal tells us what each provider supports; anything supported by
/// both sides has to interoperate, because TLS is a wire protocol and there is
/// only one correct encoding.
fn check(results: &[((&'static str, &'static str), Outcome)]) {
    let lookup = |name: &str| {
        results
            .iter()
            .find(|((c, s), _)| *c == name && *s == name)
            .map(|(_, outcome)| outcome.is_ok())
            .unwrap()
    };

    let mut failures = Vec::new();
    for ((client, server), outcome) in results {
        let expected = lookup(client) && lookup(server);
        if expected && !outcome.is_ok() {
            let Outcome::Failed(why) = outcome else {
                unreachable!()
            };
            failures.push(format!(
                "{client} client against {server} server failed, though both \
                 succeed against themselves: {why}"
            ));
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn tls13_every_provider_pair_and_key_type() {
    for key_type in KeyType::ALL {
        let results = grid(
            &format!("TLS 1.3, {} certificate", key_type.name()),
            |c, s| attempt(c, s, *key_type, &TLS13),
        );
        check(&results);
    }
}

#[test]
fn tls12_every_provider_pair_and_key_type() {
    for key_type in KeyType::ALL {
        let results = grid(
            &format!("TLS 1.2, {} certificate", key_type.name()),
            |c, s| attempt(c, s, *key_type, &TLS12),
        );
        check(&results);
    }
}

/// Every key exchange group, with both ends pinned to it.
///
/// The grids above let the two providers negotiate, which means they only ever
/// exercise whichever group both happen to prefer — in practice one. Pinning
/// each group in turn is what actually checks its wire encoding against
/// another implementation, and for the post-quantum hybrids it is the only
/// such check there is: neither *ring* nor RustCrypto has any post-quantum
/// group, so aws-lc-rs is the only independent implementation of them here.
///
/// TLS 1.3 only, because that is the only version the ML-KEM groups exist in.
#[test]
fn tls13_every_key_exchange_group() {
    for name in all_kx_group_names() {
        let results = grid(
            &format!("TLS 1.3, {name} key exchange"),
            |client, server| attempt_with_kx_group(client, server, &name),
        );
        check(&results);
    }
}

/// Handshake with both ends offering `group_name` and nothing else, checking
/// that it really is the group that got used.
fn attempt_with_kx_group(client: &Provider, server: &Provider, group_name: &str) -> Outcome {
    let (Some(client_crypto), Some(server_crypto)) = (
        client.with_only_kx_group(group_name),
        server.with_only_kx_group(group_name),
    ) else {
        return Outcome::Failed(format!("{group_name} not implemented"));
    };

    let result =
        configs_from(client_crypto, server_crypto, KeyType::P256, &[&TLS13]).and_then(|(c, s)| {
            let mut pair = Pair::new(c, s)?;
            pair.handshake()?;

            let negotiated = pair.client.negotiated_key_exchange_group().map(kx_name);
            assert_eq!(
                negotiated.as_deref(),
                Some(group_name),
                "negotiated a group other than the only one offered"
            );

            pair.transfer(&payload(20_000))
        });

    match result {
        Ok(()) => Outcome::Ok,
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

/// A server's session tickets are opaque to the client, so resumption across
/// providers must work wherever the server has a ticketer at all.
#[test]
fn resumption_across_providers() {
    for version in [&TLS13, &TLS12] {
        let results = grid(
            &format!("resumption, {:?}", version.version),
            |client, server| {
                let Ok((client_config, server_config)) =
                    configs(client, server, KeyType::P256, &[version])
                else {
                    return Outcome::Failed("configs".to_string());
                };

                // `configs` hands back `Arc`s; resumption needs to reach into
                // both configs, so unwrap them again.
                let mut client_config = Arc::unwrap_or_clone(client_config);
                let mut server_config = Arc::unwrap_or_clone(server_config);
                if let Err(e) = use_tickets(&mut client_config, &mut server_config, server) {
                    return Outcome::Failed(e.to_string());
                }

                let client_config = Arc::new(client_config);
                let server_config = Arc::new(server_config);

                // The first handshake stores a ticket, the second spends it.
                let result = Pair::new(client_config.clone(), server_config.clone()).and_then(
                    |mut first| {
                        first.handshake()?;
                        let mut second = Pair::new(client_config, server_config)?;
                        second.handshake()?;
                        Ok(second.resumed())
                    },
                );

                match result {
                    Ok(true) => Outcome::Ok,
                    Ok(false) => Outcome::Failed("did not resume".to_string()),
                    Err(e) => Outcome::Failed(e.to_string()),
                }
            },
        );

        // Here the diagonal is not the right yardstick: whether resumption
        // works depends on the *server's* ticketer alone.
        for ((client, server), outcome) in &results {
            let has_ticketer = PROVIDERS
                .iter()
                .find(|p| p.name == *server)
                .unwrap()
                .ticketer
                .is_some();
            assert_eq!(
                outcome.is_ok(),
                has_ticketer,
                "{client} client resuming against {server} server: {}",
                outcome.reason()
            );
        }
    }
}

/// Render a grid with clients down the side and servers across the top.
///
/// Failures are numbered and spelled out underneath rather than truncated into
/// a cell, because the reason a pairing fails is the interesting part.
fn render(label: &str, results: &[((&'static str, &'static str), Outcome)]) -> String {
    let mut reasons: Vec<&str> = Vec::new();
    let mut cells: Vec<((&str, &str), String)> = Vec::with_capacity(results.len());
    for (pairing, outcome) in results {
        let cell = match outcome {
            Outcome::Ok => "ok".to_string(),
            Outcome::Failed(why) => {
                let index = match reasons.iter().position(|seen| *seen == why.as_str()) {
                    Some(index) => index,
                    None => {
                        reasons.push(why);
                        reasons.len() - 1
                    }
                };
                format!("({})", index + 1)
            }
        };
        cells.push((*pairing, cell));
    }

    let width = PROVIDERS.iter().map(|p| p.name.len()).max().unwrap();

    let mut out = String::new();
    writeln!(out, "\n{label}  (rows: client, columns: server)").unwrap();

    write!(out, "  {:width$}", "").unwrap();
    for server in PROVIDERS {
        write!(out, "  {:>width$}", server.name).unwrap();
    }
    out.push('\n');

    for client in PROVIDERS {
        write!(out, "  {:width$}", client.name).unwrap();
        for server in PROVIDERS {
            let cell = cells
                .iter()
                .find(|((c, s), _)| *c == client.name && *s == server.name)
                .map(|(_, cell)| cell.as_str())
                .unwrap_or("?");
            write!(out, "  {cell:>width$}").unwrap();
        }
        out.push('\n');
    }

    for (index, reason) in reasons.iter().enumerate() {
        writeln!(out, "    ({})  {reason}", index + 1).unwrap();
    }
    out
}
