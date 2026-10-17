//! Prints what each provider actually offers.
//!
//! Every row is read out of the `CryptoProvider` at runtime — the cipher suite
//! list, the key exchange groups, the signature scheme mapping — or probed by
//! doing the operation. Nothing here is a hand-maintained claim, so it cannot
//! drift from the code.

use std::collections::BTreeSet;

use rustls::crypto::CryptoProvider;
use rustls::{SignatureScheme, SupportedCipherSuite};
use rustls_provider_compare::{all_kx_group_names, KeyType, Provider, PROVIDERS};

fn main() {
    let built: Vec<(&Provider, CryptoProvider)> =
        PROVIDERS.iter().map(|p| (p, p.build())).collect();

    section("Providers");
    let mut table = Table::new(&["provider", "backend", "pure Rust", "FIPS", "ticketer"]);
    for (provider, crypto) in &built {
        table.row(&[
            provider.name.to_string(),
            provider.backend.to_string(),
            yes_no(provider.pure_rust),
            yes_no(crypto.fips()),
            yes_no(provider.ticketer.is_some()),
        ]);
    }
    table.print();

    section("TLS 1.3 cipher suites");
    matrix(&built, |crypto| {
        crypto
            .cipher_suites
            .iter()
            .filter(|cs| matches!(cs, SupportedCipherSuite::Tls13(_)))
            .map(suite_name)
            .collect()
    });

    section("TLS 1.2 cipher suites");
    matrix(&built, |crypto| {
        crypto
            .cipher_suites
            .iter()
            .filter(|cs| matches!(cs, SupportedCipherSuite::Tls12(_)))
            .map(suite_name)
            .collect()
    });

    section("Key exchange groups");
    kx_groups(&built);

    section("Signature verification (schemes offered to the peer)");
    matrix(&built, |crypto| {
        crypto
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|(scheme, _)| scheme_name(*scheme))
            .collect()
    });

    section("Signing: private key loaded, and the scheme it picks");
    let mut table = Table::new(
        &std::iter::once("key type")
            .chain(built.iter().map(|(p, _)| p.name))
            .collect::<Vec<_>>(),
    );
    for key_type in KeyType::ALL {
        let mut row = vec![key_type.name().to_string()];
        for (_, crypto) in &built {
            row.push(signing_probe(crypto, *key_type));
        }
        table.row(&row);
    }
    table.print();

    section("QUIC support (TLS 1.3 suites carrying header protection)");
    let mut table = Table::new(&["provider", "suites with QUIC"]);
    for (provider, crypto) in &built {
        let total = crypto
            .cipher_suites
            .iter()
            .filter_map(SupportedCipherSuite::tls13)
            .count();
        let with_quic = crypto
            .cipher_suites
            .iter()
            .filter_map(SupportedCipherSuite::tls13)
            .filter(|cs| cs.quic.is_some())
            .count();
        table.row(&[provider.name.to_string(), format!("{with_quic} of {total}")]);
    }
    table.print();
}

/// Key exchange is the one place where what a provider *implements* and what
/// it *offers* come apart: the bare ML-KEM groups, and one of the two hybrids,
/// are held back from the default list. So this grid has three states rather
/// than two.
fn kx_groups(built: &[(&Provider, CryptoProvider)]) {
    let mut table = Table::new(
        &std::iter::once("")
            .chain(built.iter().map(|(p, _)| p.name))
            .collect::<Vec<_>>(),
    );

    for name in all_kx_group_names() {
        let mut row = vec![name.clone()];
        for (provider, _) in built {
            row.push(
                match (
                    provider.with_only_kx_group(&name).is_some(),
                    provider.offers_kx_group_by_default(&name),
                ) {
                    (_, true) => "default",
                    (true, false) => "opt-in",
                    (false, false) => "-",
                }
                .to_string(),
            );
        }
        table.row(&row);
    }
    table.print();
}

/// Print a feature-by-provider grid, given a way to list one provider's
/// features. The row set is the union across providers, so a provider missing
/// something shows a gap rather than a shorter list.
fn matrix(
    built: &[(&Provider, CryptoProvider)],
    features_of: impl Fn(&CryptoProvider) -> Vec<String>,
) {
    let per_provider: Vec<Vec<String>> = built
        .iter()
        .map(|(_, crypto)| features_of(crypto))
        .collect();

    let all: BTreeSet<&String> = per_provider.iter().flatten().collect();

    let mut table = Table::new(
        &std::iter::once("")
            .chain(built.iter().map(|(p, _)| p.name))
            .collect::<Vec<_>>(),
    );
    for feature in all {
        let mut row = vec![feature.clone()];
        for features in &per_provider {
            row.push(
                if features.contains(feature) {
                    "yes"
                } else {
                    "-"
                }
                .to_string(),
            );
        }
        table.row(&row);
    }
    table.print();
}

/// Try to load a private key and sign with it, reporting which scheme the
/// provider chose. This is the one capability that cannot be read off a list:
/// providers differ in the key encodings they parse and the curves they hold
/// private keys for.
fn signing_probe(crypto: &CryptoProvider, key_type: KeyType) -> String {
    let key = match crypto.key_provider.load_private_key(key_type.key()) {
        Ok(key) => key,
        Err(e) => return short_error(&e.to_string()),
    };

    let offered = crypto
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(scheme, _)| *scheme)
        .collect::<Vec<_>>();

    let Some(signer) = key.choose_scheme(&offered) else {
        return "no scheme".to_string();
    };

    match signer.sign(b"comparison probe") {
        Ok(_) => scheme_name(signer.scheme()),
        Err(e) => short_error(&e.to_string()),
    }
}

/// Error messages are prose and some are long; keep tables readable.
fn short_error(message: &str) -> String {
    const LIMIT: usize = 34;
    if message.len() <= LIMIT {
        return message.to_string();
    }
    format!("{}...", &message[..LIMIT - 3])
}

fn suite_name(suite: &SupportedCipherSuite) -> String {
    format!("{:?}", suite.suite())
}

fn scheme_name(scheme: SignatureScheme) -> String {
    format!("{scheme:?}")
}

fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_string()
}

fn section(title: &str) {
    println!("\n{title}\n{}", "=".repeat(title.len()));
}

/// A minimal left-aligned column printer.
struct Table {
    widths: Vec<usize>,
    rows: Vec<Vec<String>>,
}

impl Table {
    fn new(header: &[&str]) -> Self {
        Self {
            widths: header.iter().map(|h| h.len()).collect(),
            rows: vec![header.iter().map(|h| h.to_string()).collect()],
        }
    }

    fn row(&mut self, cells: &[String]) {
        assert_eq!(cells.len(), self.widths.len(), "ragged table");
        for (width, cell) in self.widths.iter_mut().zip(cells) {
            *width = (*width).max(cell.len());
        }
        self.rows.push(cells.to_vec());
    }

    fn print(&self) {
        for (index, row) in self.rows.iter().enumerate() {
            let line: Vec<String> = row
                .iter()
                .zip(&self.widths)
                .map(|(cell, width)| format!("{cell:width$}"))
                .collect();
            println!("  {}", line.join("  ").trim_end());

            if index == 0 {
                let rule: Vec<String> = self.widths.iter().map(|w| "-".repeat(*w)).collect();
                println!("  {}", rule.join("  "));
            }
        }
    }
}
