//! Post-quantum key exchange: ML-KEM from `cryptoxide`, on its own and paired
//! with a classical group.
//!
//! ML-KEM (FIPS 203) is a key *encapsulation* mechanism rather than a
//! Diffie-Hellman, so the two shares are not symmetric: the client sends an
//! encapsulation key and the server replies with a ciphertext computed from
//! it.  That data dependency is why [`SupportedKxGroup::start_and_complete`]
//! is implemented here — rustls' default implementation assumes a share each
//! side can compute without having seen the other's.
//!
//! On its own ML-KEM stakes the whole exchange on the module lattice problem
//! being hard.  The hybrids are what is actually deployed: they concatenate
//! an ML-KEM secret with an ECDH secret, so the result is no weaker than the
//! better of the two, and they are what [draft-ietf-tls-ecdhe-mlkem]
//! specifies.
//!
//! [draft-ietf-tls-ecdhe-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use crate::kx;

/// What a peer offering a share of the wrong shape gets back.
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The [X25519MLKEM768] hybrid: ML-KEM-768 alongside X25519.
///
/// This is the group the deployed post-quantum web uses.  Note the ordering
/// quirk it is specified with: the ML-KEM half comes first, both in the key
/// share and in the concatenated secret.
///
/// [X25519MLKEM768]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: &kx::X25519Group,
    post_quantum: &mlkem768::Group,
    name: NamedGroup::X25519MLKEM768,
    layout: Layout {
        classical_share_len: kx::X25519_LEN,
        post_quantum_client_share_len: mlkem768::ENCAPSULATION_KEY_LEN,
        post_quantum_server_share_len: mlkem768::CIPHERTEXT_LEN,
        post_quantum_first: true,
    },
};

/// The [SECP256R1MLKEM768] hybrid: ML-KEM-768 alongside ECDH on P-256.
///
/// Same construction as [`X25519MLKEM768`], but with the two halves the other
/// way round — the draft assigns the orders independently, and this one puts
/// the classical share first.
///
/// [SECP256R1MLKEM768]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: &kx::p256::Group,
    post_quantum: &mlkem768::Group,
    name: NamedGroup::secp256r1MLKEM768,
    layout: Layout {
        classical_share_len: kx::p256::POINT_LEN,
        post_quantum_client_share_len: mlkem768::ENCAPSULATION_KEY_LEN,
        post_quantum_server_share_len: mlkem768::CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// ML-KEM-768 on its own, with no classical half ([draft-ietf-tls-mlkem]).
///
/// Offered for completeness rather than for use: without a classical
/// component, a break of the lattice assumption breaks the exchange outright.
/// Prefer [`X25519MLKEM768`].
///
/// [draft-ietf-tls-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/
pub static MLKEM768: &dyn SupportedKxGroup = &mlkem768::Group;

/// ML-KEM-1024 on its own ([draft-ietf-tls-mlkem]).
///
/// The same caveat as [`MLKEM768`] applies.
///
/// [draft-ietf-tls-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/
pub static MLKEM1024: &dyn SupportedKxGroup = &mlkem1024::Group;

// -------------------------------------------------------------------------
// ML-KEM
// -------------------------------------------------------------------------

/// One module per parameter set: `cryptoxide` gives each of them its own
/// concrete key and ciphertext types, with the sizes baked in, so the shared
/// code is generated rather than parameterised.
macro_rules! mlkem_group {
    ($modname:ident, $named:ident, $ek:ident, $dk:ident, $ct:ident,
     $keypair:ident, $encapsulate:ident, $decapsulate:ident) => {
        pub(crate) mod $modname {
            use alloc::boxed::Box;
            use core::fmt;

            use cryptoxide::mlkem::{
                $ct, $decapsulate, $dk, $ek, $encapsulate, $keypair, SEED_LENGTH,
            };
            use rustls::crypto::{
                ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
            };
            use rustls::ffdhe_groups::FfdheGroup;
            use rustls::{Error, NamedGroup, ProtocolVersion};

            use super::INVALID_KEY_SHARE;
            use crate::random;

            // Read by the `Layout` of any hybrid built on this parameter
            // set, which for now means only ML-KEM-768.
            /// Bytes in an encapsulation key, which is what the client sends.
            #[allow(dead_code)]
            pub(crate) const ENCAPSULATION_KEY_LEN: usize = $ek::LENGTH;
            /// Bytes in a ciphertext, which is what the server sends back.
            #[allow(dead_code)]
            pub(crate) const CIPHERTEXT_LEN: usize = $ct::LENGTH;

            pub(crate) struct Group;

            impl SupportedKxGroup for Group {
                /// The client's half: generate a key pair and offer the
                /// encapsulation key.
                fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                    // FIPS 203 algorithm 19 takes two independent seeds: `d`
                    // determines the key pair, `z` the secret that implicit
                    // rejection hands out for a bogus ciphertext.
                    let mut d = [0u8; SEED_LENGTH];
                    let mut z = [0u8; SEED_LENGTH];
                    random::fill(&mut d)?;
                    random::fill(&mut z)?;

                    let (encapsulation, decapsulation) = $keypair(&d, &z);
                    Ok(Box::new(KeyExchange {
                        decapsulation,
                        encapsulation,
                    }))
                }

                /// The server's half, which cannot be split in two: the
                /// ciphertext it sends only exists once the client's key is
                /// known.
                fn start_and_complete(
                    &self,
                    client_share: &[u8],
                ) -> Result<CompletedKeyExchange, Error> {
                    // `try_from` is the input validation of FIPS 203 section
                    // 7.2: the right length, and every coefficient already
                    // reduced.  A key failing either was not produced by key
                    // generation.
                    let encapsulation =
                        $ek::try_from(client_share).map_err(|_| INVALID_KEY_SHARE)?;

                    let mut m = [0u8; SEED_LENGTH];
                    random::fill(&mut m)?;

                    let (ciphertext, secret) = $encapsulate(&encapsulation, &m);
                    Ok(CompletedKeyExchange {
                        group: NamedGroup::$named,
                        pub_key: ciphertext.as_ref().to_vec(),
                        secret: SharedSecret::from(secret.as_ref()),
                    })
                }

                fn name(&self) -> NamedGroup {
                    NamedGroup::$named
                }

                fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                    None
                }

                fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                    version == ProtocolVersion::TLSv1_3
                }
            }

            impl fmt::Debug for Group {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.name().fmt(f)
                }
            }

            struct KeyExchange {
                decapsulation: $dk,
                encapsulation: $ek,
            }

            impl ActiveKeyExchange for KeyExchange {
                fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
                    // What the peer sends back is not a public key at all but
                    // the ciphertext encapsulated against ours.
                    let ciphertext = $ct::try_from(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;

                    // Decapsulation of a well-formed ciphertext never fails:
                    // one that was not produced against this key yields an
                    // unrelated secret instead of an error, which is the
                    // implicit rejection of FIPS 203 algorithm 18.  The
                    // handshake then fails at the Finished check, which is
                    // the right place for it to fail.
                    let secret = $decapsulate(&self.decapsulation, &ciphertext);
                    Ok(SharedSecret::from(secret.as_ref()))
                }

                fn pub_key(&self) -> &[u8] {
                    self.encapsulation.as_ref()
                }

                fn group(&self) -> NamedGroup {
                    NamedGroup::$named
                }

                fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                    None
                }
            }
        }
    };
}

mlkem_group!(
    mlkem768,
    MLKEM768,
    EncapsulationKey768,
    DecapsulationKey768,
    Ciphertext768,
    keypair768,
    encapsulate768,
    decapsulate768
);

mlkem_group!(
    mlkem1024,
    MLKEM1024,
    EncapsulationKey1024,
    DecapsulationKey1024,
    Ciphertext1024,
    keypair1024,
    encapsulate1024,
    decapsulate1024
);

// -------------------------------------------------------------------------
// The hybrid combiner
// -------------------------------------------------------------------------

/// Two key exchanges run side by side, their shares and their secrets
/// concatenated.
///
/// The combiner is the trivial one of
/// [draft-ietf-tls-hybrid-design]: no KDF over the two secrets, because the
/// TLS 1.3 key schedule already runs the concatenation through HKDF-Extract.
///
/// [draft-ietf-tls-hybrid-design]: https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/
struct Hybrid {
    classical: &'static dyn SupportedKxGroup,
    post_quantum: &'static dyn SupportedKxGroup,
    name: NamedGroup,
    layout: Layout,
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;

        let share = self
            .layout
            .concat(post_quantum.pub_key(), classical.pub_key());

        Ok(Box::new(ActiveHybrid {
            classical,
            post_quantum,
            name: self.name,
            layout: self.layout,
            share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split(client_share, self.layout.post_quantum_client_share_len)
            .ok_or(INVALID_KEY_SHARE)?;

        let classical = self.classical.start_and_complete(classical_share)?;
        let post_quantum = self.post_quantum.start_and_complete(post_quantum_share)?;

        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: self
                .layout
                .concat(&post_quantum.pub_key, &classical.pub_key),
            // By value rather than by slice: `SharedSecret` zeroizes what it
            // owns when it is dropped, and handing it a borrow would leave
            // the concatenation behind as an unzeroed copy.
            secret: SharedSecret::from(self.layout.concat(
                post_quantum.secret.secret_bytes(),
                classical.secret.secret_bytes(),
            )),
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    name: NamedGroup,
    layout: Layout,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split(peer_pub_key, self.layout.post_quantum_server_share_len)
            .ok_or(INVALID_KEY_SHARE)?;

        let classical = self.classical.complete(classical_share)?;
        let post_quantum = self.post_quantum.complete(post_quantum_share)?;

        Ok(SharedSecret::from(self.layout.concat(
            post_quantum.secret_bytes(),
            classical.secret_bytes(),
        )))
    }

    /// Let a server that does not know this hybrid pick the classical half
    /// instead.
    ///
    /// rustls sends the classical share alongside the hybrid one when this is
    /// implemented, so a server offering only X25519 can be handshaked with
    /// in one round trip and without a second key exchange setup.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.name
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

/// Where each half sits in a concatenated share or secret.
///
/// The two hybrids disagree about the order — X25519MLKEM768 puts the
/// post-quantum half first, SECP256R1MLKEM768 puts it second — so the order
/// is data rather than something the code can assume.
#[derive(Clone, Copy)]
struct Layout {
    /// Bytes in the classical share, which is the same in both directions.
    classical_share_len: usize,
    /// Bytes in the post-quantum share a client sends: an encapsulation key.
    post_quantum_client_share_len: usize,
    /// Bytes in the post-quantum share a server sends: a ciphertext.
    post_quantum_server_share_len: usize,
    /// Whether the post-quantum half comes first.
    post_quantum_first: bool,
}

impl Layout {
    /// Split a received share into its post-quantum and classical halves, in
    /// that order, rejecting anything that is not exactly the right length.
    fn split<'a>(
        &self,
        share: &'a [u8],
        post_quantum_share_len: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        if share.len() != self.classical_share_len + post_quantum_share_len {
            return None;
        }

        Some(match self.post_quantum_first {
            true => share.split_at(post_quantum_share_len),
            false => {
                let (classical, post_quantum) = share.split_at(self.classical_share_len);
                (post_quantum, classical)
            }
        })
    }

    fn concat(&self, post_quantum: &[u8], classical: &[u8]) -> Vec<u8> {
        match self.post_quantum_first {
            true => [post_quantum, classical].concat(),
            false => [classical, post_quantum].concat(),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// Every group in this module, with the share sizes the drafts fix.
    ///
    /// Spelling the numbers out is the point: a layout that split the shares
    /// in the wrong place, or put the halves the wrong way round, would still
    /// interoperate with itself and fail only against another implementation.
    const GROUPS: &[(&dyn SupportedKxGroup, usize, usize, usize)] = &[
        // group, client share, server share, shared secret
        (X25519MLKEM768, 1184 + 32, 1088 + 32, 32 + 32),
        (SECP256R1MLKEM768, 65 + 1184, 65 + 1088, 32 + 32),
        (MLKEM768, 1184, 1088, 32),
        (MLKEM1024, 1568, 1568, 32),
    ];

    /// A whole exchange, as the two ends of a handshake would do it.
    fn exchange(group: &dyn SupportedKxGroup) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let client = group.start().unwrap();
        let client_share = client.pub_key().to_vec();

        let server = group.start_and_complete(&client_share).unwrap();
        let client_secret = client.complete(&server.pub_key).unwrap();

        (
            client_share,
            server.pub_key,
            client_secret.secret_bytes().to_vec(),
            server.secret.secret_bytes().to_vec(),
        )
    }

    #[test]
    fn both_ends_reach_the_same_secret() {
        for (group, ..) in GROUPS {
            let (_, _, client_secret, server_secret) = exchange(*group);
            assert_eq!(client_secret, server_secret, "{:?}", group.name());
            assert!(!client_secret.iter().all(|b| *b == 0));
        }
    }

    #[test]
    fn shares_and_secrets_are_the_specified_sizes() {
        for (group, client_len, server_len, secret_len) in GROUPS {
            let (client_share, server_share, secret, _) = exchange(*group);
            assert_eq!(client_share.len(), *client_len, "{:?}", group.name());
            assert_eq!(server_share.len(), *server_len, "{:?}", group.name());
            assert_eq!(secret.len(), *secret_len, "{:?}", group.name());
        }
    }

    #[test]
    fn each_half_of_a_hybrid_secret_is_its_own() {
        // The concatenation must really be the two independent secrets, in
        // the order the draft gives, rather than one of them twice or a
        // digest of the pair.
        let (_, _, secret, _) = exchange(X25519MLKEM768);
        let (mlkem, x25519) = secret.split_at(32);
        assert_ne!(mlkem, x25519);

        // The classical half is what a bare X25519 exchange would produce, so
        // it is 32 bytes of ECDH output rather than KEM output; there is no
        // way to check that from outside, but it must at least not be zero.
        assert!(!x25519.iter().all(|b| *b == 0));
    }

    #[test]
    fn wrongly_sized_shares_are_rejected() {
        for (group, client_len, server_len, _) in GROUPS {
            // A server given a client share of the wrong length.
            for len in [0, client_len - 1, client_len + 1] {
                assert!(
                    group.start_and_complete(&vec![0u8; len]).is_err(),
                    "{:?} accepted a {len} byte client share",
                    group.name()
                );
            }

            // A client given a server share of the wrong length.
            for len in [0, server_len - 1, server_len + 1] {
                assert!(
                    group.start().unwrap().complete(&vec![0u8; len]).is_err(),
                    "{:?} accepted a {len} byte server share",
                    group.name()
                );
            }
        }
    }

    #[test]
    fn malformed_encapsulation_keys_are_rejected() {
        // FIPS 203 section 7.2 requires every 12-bit coefficient of an
        // encapsulation key to be already reduced modulo q = 3329.  All-ones
        // bytes are not, so this is the right length but not a possible key.
        assert!(MLKEM768.start_and_complete(&[0xffu8; 1184]).is_err());
        assert!(X25519MLKEM768
            .start_and_complete(&[0xffu8; 1184 + 32])
            .is_err());
    }

    #[test]
    fn a_tampered_ciphertext_gives_a_different_secret_rather_than_an_error() {
        // Implicit rejection: ML-KEM has no way to say "that ciphertext is
        // not mine", and must not, since answering that question would hand
        // an attacker a decryption oracle.  The handshake catches it at the
        // Finished check instead.
        let client = MLKEM768.start().unwrap();
        let honest = MLKEM768.start_and_complete(client.pub_key()).unwrap();

        let mut tampered = honest.pub_key.clone();
        tampered[0] ^= 1;

        let secret = client.complete(&tampered).unwrap();
        assert_ne!(secret.secret_bytes(), honest.secret.secret_bytes());
    }

    #[test]
    fn a_hybrid_offers_its_classical_half_separately() {
        for (group, classical, len) in [
            (X25519MLKEM768, NamedGroup::X25519, 32),
            (SECP256R1MLKEM768, NamedGroup::secp256r1, 65),
        ] {
            let kx = group.start().unwrap();
            let (name, share) = kx.hybrid_component().unwrap();
            assert_eq!(name, classical);
            assert_eq!(share.len(), len);

            // And a server that picks the classical group instead must reach
            // the same secret as a bare exchange in that group would.
            let share = share.to_vec();
            let classical_group = crate::ALL_KX_GROUPS
                .iter()
                .find(|g| g.name() == classical)
                .unwrap();
            let server = classical_group.start_and_complete(&share).unwrap();

            let secret = kx.complete_hybrid_component(&server.pub_key).unwrap();
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        }
    }

    #[test]
    fn everything_here_is_tls13_only() {
        for (group, ..) in GROUPS {
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
            assert!(group.ffdhe_group().is_none());
            assert!(!group.fips());
        }
    }
}
