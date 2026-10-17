# Comparing `rustls-cryptoxide` with the other providers

Four rustls `CryptoProvider`s, measured against each other:

| | backend | language |
|---|---|---|
| `cryptoxide` | [cryptoxide] + [eccoxide] — this repository | pure Rust |
| `rustcrypto` | [rustls-rustcrypto], the RustCrypto organisation's provider | pure Rust |
| `ring` | rustls' built-in [ring] provider | C and assembly |
| `aws-lc-rs` | rustls' built-in [aws-lc-rs] provider, and its default | C and assembly |

Everything here is written against rustls' own provider traits, so no provider
is special-cased: the same code path measures all of them, and a difference in
the result is a difference in the provider rather than in the harness.

This is a separate crate, outside the library's workspace, because it pulls in
a C toolchain and the whole RustCrypto dependency tree — neither of which the
library under measurement should acquire.

## What it can tell you

### Capabilities

```console
cargo run --bin matrix
```

Reads each provider's cipher suite list, key exchange groups and signature
scheme mapping out of its `CryptoProvider` at runtime, and probes private-key
loading by loading each test key and signing with it. Nothing in the output is
a hand-maintained claim, so it cannot go stale.

Key exchange has three states rather than two, because what a provider
implements and what it offers come apart there: the bare ML-KEM groups, and
one of the two post-quantum hybrids, are held back from the default list.

### Interoperability

```console
cargo test --test interop -- --nocapture
```

Handshakes every provider's client against every provider's server, for TLS
1.3 and TLS 1.2, for each certificate key type, and again for ticket
resumption — 16 pairings per grid. Cross-provider handshakes are the useful
part: a provider talking only to itself proves very little, because both sides
can agree on the same wrong answer.

A further grid pins both ends to one key exchange group in turn, and asserts
that the group actually negotiated is the one offered. Left to negotiate, two
providers only ever exercise whichever group they both prefer; pinning is what
reaches the rest. It is also the only independent check of the post-quantum
hybrids anywhere in this repository — neither ring nor RustCrypto has a
post-quantum group, so aws-lc-rs is the sole other implementation of them
here.

The expectation is derived rather than written down. A pairing must succeed
exactly when each side succeeds against itself, because TLS is a wire protocol
and there is only one correct encoding, so adding a provider or a curve needs
no change to the test.

### Performance

```console
cargo bench                  # takes a while; writes target/criterion
cargo run --bin summary      # lay the results out side by side
```

Measured at two levels:

- **What an application feels** — `handshake/` (full and resumed, per version
  and key type) and `bulk/` (throughput once a connection is up).
- **Where the difference comes from** — `hash/`, `hmac/`, `hkdf/`, `prf/`,
  `aead/`, `kx/`, `verify/` and `sign/`.

`cargo bench` prints each measurement as it is taken, which is unreadable
across four providers and forty benchmarks; `summary` reads the JSON criterion
leaves behind and prints a table per family, with each provider also expressed
as a multiple of this crate's own result.

Notes on reading the numbers:

- `bulk/` runs the handshake outside the timed loop and moves bytes through
  in-memory buffers, so it includes the harness' copying. That cost is
  identical for every provider.
- `aead/` builds keys directly, which rustls only allows at the maximum key
  length of 32 bytes, so it covers the 32-byte-key suites. AES-128-GCM is
  covered end to end by `bulk/` instead.
- `verify/` uses the library's own OpenSSL-generated signature vectors, and
  checks each signature verifies before timing it, so no provider is being
  timed on a fast rejection path.
- `kx/` times a *whole* exchange — the client's key generation, the server's
  half, and the client's completion. Only half of it would be the natural
  measurement for a Diffie-Hellman, but a KEM ciphertext only exists once the
  client's key is known, so there is no peer share to precompute; measuring
  both halves is the one shape that means the same thing for every group.
- A `-` means the provider does not offer that algorithm at all.

## Without a C toolchain

aws-lc-rs is built from C sources and needs cmake and a C compiler. To compare
only the pure-Rust providers and ring:

```console
cargo test --no-default-features --test interop -- --nocapture
cargo bench --no-default-features
```

[cryptoxide]: https://docs.rs/cryptoxide
[eccoxide]: https://docs.rs/eccoxide
[rustls-rustcrypto]: https://github.com/RustCrypto/rustls-rustcrypto
[ring]: https://github.com/briansmith/ring
[aws-lc-rs]: https://github.com/aws/aws-lc-rs
