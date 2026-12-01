# rustls-cryptoxide

A [rustls](https://docs.rs/rustls) `CryptoProvider` implemented with
[cryptoxide](https://docs.rs/cryptoxide) and
[eccoxide](https://docs.rs/eccoxide).

Both are pure Rust — no C, no assembly, no build scripts — so the whole TLS
stack cross-compiles wherever `rustc` does.

```
rustls-cryptoxide
├── cryptoxide      SHA-2, AES-GCM, ChaCha20-Poly1305, ML-KEM
├── eccoxide        ECDH and ECDSA on P-256, P-384, P-521; X25519, Ed25519
├── getrandom       the OS entropy source
└── rustls
    ├── rustls-webpki
    ├── rustls-pki-types
    ├── untrusted, zeroize, subtle, once_cell, log
```

## Usage

Install it once, early in `main`, and every rustls API that reaches for the
process default provider will use it:

```rust
rustls_cryptoxide::default_provider()
    .install_default()
    .expect("a provider was already installed");

let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
let config = rustls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
```

Or pass it explicitly, which is what a library should do rather than claiming
the process-wide default:

```rust
let config = rustls::ClientConfig::builder_with_provider(
    Arc::new(rustls_cryptoxide::default_provider()),
)
.with_safe_default_protocol_versions()?
.with_root_certificates(roots)
.with_no_client_auth();
```

Two complete programs are in `examples/`:

```shell
cargo run --example client -- example.com
cargo run --example server        # then: curl --cacert tests/data/p256.ca.pem https://localhost:4443/
```

## What is supported

|                          |                                                                       |
| ------------------------ | --------------------------------------------------------------------- |
| Protocol versions        | TLS 1.3, TLS 1.2                                                      |
| Cipher suites            | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (TLS 1.3 and TLS 1.2 ECDHE) |
| Key exchange             | X25519MLKEM768, SECP256R1MLKEM768, X25519, P-256, P-384, P-521; bare ML-KEM-768 and ML-KEM-1024 on request |
| Signature verification   | ECDSA (all nine curve/digest pairings), Ed25519, RSA PKCS#1 v1.5, RSA PSS |
| Signing                  | ECDSA (P-256, P-384, P-521), Ed25519                                  |
| Hashes                   | SHA-256, SHA-384, SHA-512                                             |
| Private key encodings    | PKCS#8, SEC1                                                          |
| Session tickets          | optional AES-256-GCM ticketer with key rotation                       |

Post-quantum key exchange is offered first by default, which is what rustls'
own providers do. It is not free: ML-KEM-768 here costs about 78 µs for a
whole exchange, so a full TLS 1.3 handshake goes from roughly 260 µs to 345 µs
on an M-series laptop. Set `CryptoProvider::kx_groups` to a list without the
hybrids to decline it, or to `ALL_KX_GROUPS` to add the bare ML-KEM groups.

## What is not supported

- **RSA signing.** RSA *verification* is implemented, so a client can
  authenticate the RSA certificates most of the web still uses. Signing is a
  private-key operation and doing it safely needs blinding and constant-time
  arithmetic that this crate does not provide, so it is left out rather than
  done badly. A server — or a client presenting a certificate — needs an ECDSA
  or Ed25519 key. Loading an RSA key fails with a message saying so.
- **QUIC.** The `rustls::quic` header-protection interface is not implemented,
  so the TLS 1.3 suites here report no QUIC support.
- **The CBC-and-HMAC TLS 1.2 suites**, and static RSA key transport. Both are
  obsolete; rustls' own providers do not offer them either.
- **Post-quantum signatures.** `cryptoxide` 0.6.4 added ML-DSA, and rustls has
  the `ML_DSA_44/65/87` codepoints, so verification could be wired up — but
  nothing here could check it. No other rustls provider implements ML-DSA, so
  there is no cross-provider handshake to run it against, and rustls itself
  has only the codepoints: `SignatureScheme::algorithm()` maps them to
  `Unknown(0)`, which is harmless in TLS 1.3 but leaves TLS 1.2 unable to
  match such a key to a suite. OpenSSL 3.5 and later can issue ML-DSA
  certificates and produce signatures, so the vector tests *are* possible;
  what is missing is a second TLS implementation to disagree with.
- **FIPS.** Nothing is FIPS-validated; `fips()` returns `false` throughout.

## Where the cryptography comes from

| rustls interface                    | implementation                                            |
| ----------------------------------- | --------------------------------------------------------- |
| `hash::Hash`                        | `cryptoxide::hashing::sha2`                               |
| `hmac::Hmac`                        | `cryptoxide::hmac`                                        |
| `tls13::Hkdf`, `tls12::Prf`         | rustls' `HkdfUsingHmac` / `PrfUsingHmac` over that HMAC   |
| `cipher::Tls13AeadAlgorithm`, `cipher::Tls12AeadAlgorithm` | `cryptoxide::aes_gcm`, `cryptoxide::chacha20poly1305` |
| `SupportedKxGroup` (X25519)         | `eccoxide::protocol::x25519`                              |
| `SupportedKxGroup` (P-256/384/521)  | `eccoxide::curve::sec2`                                   |
| `SupportedKxGroup` (ML-KEM, and the hybrids over it) | `cryptoxide::mlkem`, with the combiner in `src/pq.rs` |
| `SignatureVerificationAlgorithm` (ECDSA) | `eccoxide::protocol::ecdsa`                          |
| `SignatureVerificationAlgorithm` (Ed25519) | `eccoxide::protocol::ed25519`                      |
| `SignatureVerificationAlgorithm` (RSA) | `src/rsa/`, over a Montgomery `modexp` written here    |
| `SigningKey` / `Signer`             | `eccoxide::protocol::ecdsa`, `eccoxide::protocol::ed25519` |
| `SecureRandom`                      | `getrandom`                                               |

Two pieces are not simply taken from a dependency:

- **The hybrid key exchange combiner.** `cryptoxide` supplies ML-KEM, but
  putting it beside a classical group is a TLS concern rather than a
  cryptographic one, and rustls keeps its own combiner private to the
  aws-lc-rs provider. `src/pq.rs` has one: it concatenates the two shares and
  the two secrets, in the order
  [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
  gives — which is *not* the same order for the two hybrids, the post-quantum
  half coming first in X25519MLKEM768 and second in SECP256R1MLKEM768. No KDF
  over the pair: the TLS 1.3 key schedule already runs the concatenation
  through HKDF-Extract.
- **RSA verification.** Neither dependency implements RSA. `src/rsa/bigint.rs`
  is a fixed-modulus Montgomery exponentiation — around 200 lines, using only
  multiplication and comparison, with `R² mod n` obtained by repeated doubling
  so that no long division is needed. `src/rsa/mod.rs` builds
  EMSA-PKCS1-v1_5 and EMSA-PSS on top. Everything it touches is public data,
  so it is written for clarity rather than constant time, and it is
  deliberately unusable for a private-key operation.

## Testing

```shell
cargo test                                          # unit + integration
cargo test --test network -- --ignored --nocapture  # against real servers
```

Beyond the unit tests, the suite checks the provider against implementations
that were not written here, which is the only way a record-layer or encoding
disagreement shows up:

- **Cross-provider handshakes** (`tests/handshake.rs`) run this provider
  against rustls' own *ring* provider in both directions, for every cipher
  suite, every key exchange group, both protocol versions, with and without
  client certificates, and over resumption. The `ECDHE_RSA` suites and RSA
  certificate verification are covered by the *ring*-server direction. *ring*
  has no post-quantum group at all, which makes it the right peer for the
  other half of that story: a handshake against it must still settle on
  X25519 in a single round trip, with no `HelloRetryRequest`.
- **OpenSSL signature vectors** (`tests/signatures.rs`) verify signatures
  produced by OpenSSL for every RSA scheme at 2048 and 4096 bits, for ECDSA on
  each curve, and for Ed25519 — along with negative cases: every single-byte
  mutation, cross-scheme confusion, wrong keys, wrong lengths and trailing
  DER garbage.
- **Real servers** (`tests/network.rs`, ignored by default) handshake with the
  public web, and check that expired, misnamed and untrusted certificates are
  rejected. Cloudflare and Google are handshaked with over X25519MLKEM768
  specifically: agreeing on a secret with a production server means the share
  layout matches an ML-KEM implementation this crate has never seen.

`tests/data/generate.sh` regenerates the certificates, keys and signature
vectors with OpenSSL.

The examples have also been checked by hand against `curl` and
`openssl s_client` as peers, across every suite and group.

## Comparing against the other providers

`compare/` is a separate crate that measures this provider against
[rustls-rustcrypto], *ring* and *aws-lc-rs* through rustls' own traits, so no
provider is special-cased:

```shell
cd compare
cargo run --bin matrix                          # what each provider offers
cargo test --test interop -- --nocapture        # every client x server pairing
cargo bench && cargo run --bin summary          # timings, side by side
```

Its interop grid also pins each key exchange group in turn, which is where the
post-quantum groups get checked against another implementation: aws-lc-rs is
the only other provider here that has any, and both hybrids interoperate with
it in both directions.

It is outside this crate's workspace, and excluded from the package, because
it needs a C toolchain for aws-lc-rs and the whole RustCrypto dependency tree.
See `compare/README.md`.

## WebAssembly

`wasm32-unknown-unknown` has neither an OS to ask for randomness nor a clock,
so it needs the `wasm-js` feature:

```shell
cargo build --features wasm-js --target wasm32-unknown-unknown
```

Other targets need nothing extra. `aarch64-unknown-linux-musl`,
`x86_64-pc-windows-msvc`, `riscv64gc-unknown-linux-gnu` and
`armv7-unknown-linux-gnueabihf` all build as-is.

## Without `std`

The crate is `#![no_std]` and needs only `core` and `alloc`. `std` is a
default feature; turn it off, along with rustls' own, for a target with no
operating system or no libc:

```toml
rustls-cryptoxide = { version = "0.1", default-features = false }
rustls = { version = "0.23", default-features = false, features = ["tls12"] }
```

What the platform then has to supply, or do without:

- **A clock.** rustls has none without `std`, so configurations are built
  with `ClientConfig::builder_with_details` and
  `ServerConfig::builder_with_details`, passing a `TimeProvider`.
- **Randomness.** getrandom still provides it, and it knows most operating
  systems by itself. On a target with none, pick a backend with
  `RUSTFLAGS='--cfg getrandom_backend="..."'`: `"custom"`, with an
  `__getrandom_v03_custom` function defined by the application, or one of
  `"rdrand"` (x86), `"rndr"` (AArch64) and `"efi_rng"` (UEFI). See the
  [getrandom documentation](https://docs.rs/getrandom/0.4/getrandom/#opt-in-backends).
- **Session ticket rotation.** `Ticketer::new` is built on rustls'
  `TicketRotator`, which is `std`-only. `Ticketer::single_key` is always
  there: one key, never replaced, which can be used directly or given to
  rustls' `TicketSwitcher` along with a lock and a clock.
- **I/O.** `ClientConnection` and `ServerConnection` are built on `std::io`,
  so a `no_std` program uses the `rustls::unbuffered` API instead.

Atomic compare-and-swap is required, because rustls itself needs it:
`thumbv6m-none-eabi` and `riscv32imc-unknown-none-elf` are out of reach,
`thumbv7m-none-eabi` and `riscv32imac-unknown-none-elf` are not.

The `no_std` build has been checked on `thumbv7m-none-eabi`,
`riscv32imac-unknown-none-elf`, `riscv64gc-unknown-none-elf` and
`aarch64-unknown-uefi`, and by running TLS 1.3 and TLS 1.2 handshakes, with
both ECDSA and Ed25519 certificates, between a client and a server on bare
metal riscv64 under qemu.

## Status

This has not been audited. The cryptographic primitives come from cryptoxide
and eccoxide; what is new here is the glue, the RSA verification, and the
hybrid key exchange combiner. Read it before relying on it.

## Licence

MIT OR Apache-2.0, matching rustls, cryptoxide and eccoxide.

[rustls-rustcrypto]: https://github.com/RustCrypto/rustls-rustcrypto
